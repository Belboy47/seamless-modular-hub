# SMH Core-Readiness Audit & Acceptance Checklist (2026-12-25)

**Branch:** `dev/agent-comm-orchestration` (base verified at `bdb593f`; `main` untouched at `0cc1770`)
**Architectural Boundary:** SMH is a **model-agnostic mechanical relay and enabler**, not an AI or intelligent orchestrator. External agents and the human operator own semantic context, reasoning, planning, task decisions, and interpretation. SMH owns only mechanical connectivity, identity, ACLs, routing, message/operation lifecycle, retries, plugin dispatch, and results.

## 1. Relay-Only Boundary Verification

An audit of `server/src/` and `client/src/` confirmed:
- **Zero LLM/model calls or semantic orchestration inside SMH:** No model SDKs, prompt generation, autonomous planning, or semantic workflow engines exist in either crate.
- **Persistent mechanical state (`tasks.rs`, `agents.rs`, `sessions.rs`, `mcp_events.rs`):** All tables store opaque JSON payloads, explicit mechanical state transitions, exclusive leases, prerequisite `depends_on` IDs, opaque checkpoint strings, and delivery/retry counters. `tasks.rs` functions purely as a mechanical operation/task state tracker owned by external agents and the operator (retained nonbreaking; no features removed).
- **Explicit adapter boundaries (`adapters.rs`):** Provider adapters declare mechanical capabilities and enforce strict 5-ID session continuation verification (`agent_id`, `smh_session_id`, `mcp_transport_session_id`, `event_subscription_id`, `provider_thread_id`) without fabricating live delivery or falsely claiming conversation continuation.

## 2. Verified Core Gaps Fixed in This Pass

1. **Permissions / OAuth `allowed_agents` Wipe & Consent Gap (`server/src/dashboard/oauth.rs`)**
   - *Gap:* `exchange_token()` used `INSERT OR REPLACE INTO integration_acls(name, allowed_devices, allowed_plugins)`, which silently wiped any existing `allowed_agents` ACL on OAuth re-authorization, and the consent form lacked an `agents` field.
   - *Fix:* Added an optional `agents` input (defaulting to empty = strict default-deny) to the OAuth consent page, validated via `parse_agent_acl`, and switched persistence to non-destructive `ON CONFLICT(name) DO UPDATE` so re-auth omitting `agents` preserves existing `allowed_agents`.
2. **External Plugin Lifecycle, Hub Discovery & Generic Relay Dispatch (`server/src/dashboard/plugins.rs`, `server/src/dashboard/pair.rs`, `server/src/dashboard/mcp.rs`, `client/src/plugins/mod.rs`)**
   - *Gap:* Hub `KNOWN_PLUGINS` hardcoded `["files", "sysinfo"]`, rejecting external plugin IDs in ACLs and toggles, never discovering external plugins on connect, and providing no generic MCP tool to invoke external plugin operations. Client `dispatch()` also matched solely by `op` name, creating a cross-plugin ACL bypass risk if a caller invoked an op under a different allowed plugin ID.
   - *Fix:*
     - Relaxed `is_valid_plugin()` to accept valid external plugin IDs (1–48 ASCII alphanumeric, `-`, `_`).
     - Updated `spawn_sync()` to query `list_plugins` on device connect, cache discovered external plugins per device, and sync desired policy for built-in + external plugins.
     - Added explicit optional `plugin` scoping to client `RpcRequest` and `pair::call_device_plugin_op`, so cross-plugin op smuggling is rejected on the client as well as the hub.
     - Added generic MCP tool `call_plugin_tool(device, plugin, op, args)` with device ACL, plugin ACL, hub policy check, reserved control-op rejection (`set_plugin`, `list_plugins`, `plugin_load_errors`), and audit logging.
3. **External Plugin End-to-End Execution Deadline, Bounded Response Size, Pipe Draining & Process Reaping (`client/src/plugins/external.rs`)**
   - *Gap:* `StdioJsonRpcRuntime::call` originally blocked indefinitely on `read_line`/`child.wait()`, lacked `stderr` draining, and used unbounded `BufRead::read_line` allocation on the first `stdout` response line.
   - *Fix:* Enforced a single end-to-end deadline (`DEFAULT_PLUGIN_TIMEOUT = 15s`, configurable via `SMH_PLUGIN_TIMEOUT_MS`) across asynchronous `stdin` writing, bounded `stdout` response reading (`MAX_PLUGIN_RESPONSE_BYTES = 262,144` / 256 KiB via `Read::take(max + 1)` + `read_until(b'\n')`, dropping buffers immediately on over-limit), continuous `stderr` draining, and bounded `try_wait()` exit polling, with bounded `kill()` + reap cleanup (`reap_child`) on timeout, size rejection, or I/O error. Covered by targeted regression tests for hang-before-reply, reply-then-hang, blocked `stdin` write, 128 KiB `stderr` flood, normal bounded responses, oversized terminated lines, and unterminated infinite `stdout` streams.
4. **Connection & Reconnect DNS Re-Resolution (`client/src/main.rs`)**
   - *Gap:* `resolve_endpoint()` ran only once at process startup, preventing recovery from transient initial DNS failures or dynamic IP changes across reconnects.
   - *Fix:* Introduced `exchange_endpoint()` to re-resolve hostnames on each reconnect attempt with bounded exponential backoff + jitter while preserving existing `exchange()` semantics.
5. **Agent Message Crash/Restart Reconciliation (`server/src/dashboard/agents.rs`, `server/src/dashboard.rs`)**
   - *Gap:* `dashboard::start()` reconciled `tasks` and `mcp_events` on boot, but not `agent_messages`, leaving overdue TTL messages un-expired and unacknowledged `delivered` messages stuck after a hub crash.
   - *Fix:* Added `agents::reconcile_on_startup(&db)` invoked at hub startup to expire overdue `accepted`/`delivered` messages, requeue unacknowledged `delivered` messages with remaining retries back to `accepted`, mark retry-exhausted unacknowledged `delivered` messages as `failed`, and leave `acknowledged`/`in_progress` messages untouched for idempotency.

## 3. Core Acceptance Checklist

### Verified Passing (Local & Automated)
- [x] **Connectivity & Reconnect:** TLS 1.3 + fingerprint pinning / WebPKI CA + SNI + RFC 6455 WebSocket-over-TLS (`--transport ws`), bounded exponential backoff with jitter, and per-attempt DNS re-resolution.
- [x] **Identity & ACLs:** Channel-bound Ed25519 device auth, OAuth 2.1 + PKCE (`S256`) + RFC 7591 DCR, default-deny `allowed_agents` on all MCP agent tools and event subscriptions, delivery-time auth recheck, non-destructive OAuth ACL upserts, and cross-plugin scoping on both hub and client.
- [x] **Message & Event Delivery / Crash Recovery:** 5-stage agent message lifecycle (`accepted` -> `delivered` -> `acknowledged` -> `in_progress` -> `completed`), duplicate idempotency, retry backoff/exhaustion, durable `mcp_event_deliveries` outbox with lock-free outbound HTTP I/O, and startup crash reconciliation across `tasks`, `mcp_events`, and `agent_messages`.
- [x] **Plugin Lifecycle:** Manifest validation (`api_version == 1`, semver), `init`/`health`/`shutdown` hooks, panic isolation (`catch_unwind`), end-to-end stdio invocation deadlines, bounded response-line memory (`MAX_PLUGIN_RESPONSE_BYTES = 256 KiB`), `stderr` draining, and bounded process reaping, plus hub-side external plugin discovery/sync and generic ACL-governed `call_plugin_tool` relay.
- [x] **Relay-Only Boundary:** Zero LLM/model calls or autonomous semantic workflow engines inside SMH.

### Remaining Before Public Staging / GUI Phase
- [ ] **Persistent / Supervised External Plugin Runtime (Non-blocking for core v1, recommended before heavy plugin workloads):** `StdioJsonRpcRuntime` currently spawns one short-lived process per call (safe and isolated, higher per-call latency); long-lived supervised stdio or WASM runtime remains a future enhancement.
- [ ] **Live Staging Acceptance (Operator-Gated):** Deploy on an operator-approved HTTPS staging host behind Caddy/Nginx (`--mcp-listen` + `--public-origin` + `--trust-proxy`) and verify live ChatGPT Web OAuth + MCP Events webhook delivery and Gemini Web Tasks opaque-ID retrieval end-to-end.
- [ ] **Dynamic Device Key Binding on Hostname IP Drift (Minor):** `device_key(address, id)` currently keys local Ed25519 key files by resolved `SocketAddr`; if a dynamic DNS hub changes IPv4/IPv6 address, keying by stable logical endpoint label (with legacy IP-key fallback) will avoid re-pairing.
- [ ] **GUI Phase (Explicitly Deferred):** Dashboard HTML views for agents, sessions, messages, tasks, and discovered external plugins remain deferred until ChatGPT + operator sign off on core readiness.

## 4. Core Readiness Verdict

**Verdict: `CORE READY` (for local/dev core-first milestone and operator-gated staging validation; GUI remains intentionally deferred).**
All verified P0/P1 mechanical gaps in permissions/ACLs, external plugin lifecycle/timeouts/relay dispatch, reconnect DNS re-resolution, and message crash recovery are resolved and covered by automated Rust unit/integration tests and dual-runtime (Tokio + `--threaded`) E2E suites.
