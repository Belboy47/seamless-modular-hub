# Milestone 2.5 — Architecture Refinement Decisions

Recorded: 2026-12-24. Following the decision format in `ROADMAP.md` (problem, alternatives, evidence, and reasons to revisit).

## 1. Two-layer plugin permission hierarchy

- **Problem:** A single mutable `enabled` boolean on the client allowed a hub `set_plugin(..., true)` call to override a device-local `--disable-plugin` restriction.
- **Decision:** Separate `local_enabled` (immutable device-local startup policy) from `hub_enabled` (hub-managed runtime setting) on each `RegisteredPlugin` in `client/src/plugins/mod.rs`. Effective permission is strictly `local_enabled && hub_enabled`. `set_plugin` updates only `hub_enabled` and returns `{ local_enabled, hub_enabled, enabled }`. The hub enforces `desired_enabled` before forwarding and the device enforces both layers on dispatch.
- **Alternatives considered:**
  - Rejecting `set_plugin(true)` as an RPC error when locally disabled — rejected because the hub still needs to record that its own desired setting was acknowledged while distinguishing a `local-disabled` override from a transport failure.
  - Keeping policy hub-only — rejected because device owners must retain local veto power even if a hub or dashboard session is misconfigured.
- **Evidence:** Verified by client unit test `local_disable_cannot_be_overridden_by_hub_enable`, server unit test `distinguishes_synced_and_local_override`, and `scripts/milestone25.py` in both Tokio and `--threaded` modes.
- **Reasons to revisit:** When per-integration or per-user ACLs are added, effective permissions will expand to `local_enabled && hub_device_enabled && integration_allowed`.

## 2. Bounded concurrent HTTP/MCP processing and RPC correlation

- **Problem:** `Admin::serve` handled `tiny_http` requests sequentially on a single thread, so one slow or unresponsive device blocked unrelated devices, other AI integrations, and dashboard page loads. Device RPC frames also used a constant `"id": 1`, creating a risk of response mis-correlation after timeouts.
- **Decision:**
  - Replaced single-threaded dashboard serving with a bounded worker pool (`HTTP_WORKERS = 8`) in `server/src/dashboard/admin.rs` sharing `Arc<Server>` and `Arc<Admin>` with `Mutex<AdminState>` locked only for session/rate-limit checks (never across device RPCs).
  - Assigned monotonic `u64` RPC IDs via `AtomicU64` in `server/src/dashboard/pair.rs` (`RPC_TIMEOUT = 5s`).
  - Tracked in-flight device calls in `PendingRpc` (`HashMap<u64, (Instant, Sender)>`, bounded to `MAX_INFLIGHT_RPC = 16`, pruning expired entries) in both Tokio (`session_io`) and `--threaded` (`handle_client_io`) loops, matching incoming `RESP` frames strictly by `"id"`.
- **Alternatives considered:**
  - Spawning an unbounded thread per HTTP request — rejected to avoid thread exhaustion under bursty or stalled traffic.
  - Migrating the local loopback dashboard from `tiny_http` to an async HTTP framework — deferred to keep dependencies minimal while `tiny_http` with a bounded worker pool cleanly isolates slow device calls.
- **Evidence:** Verified in `scripts/milestone25.py` (both Tokio and `--threaded`): simultaneous requests from two integrations targeting two devices return exact correlated results, and freezing `dev-a` at the OS process level (`NtSuspendProcess` / `SIGSTOP`) leaves `dev-b` and `GET /` responsive well under 1.5s while `dev-a` times out cleanly.
- **Reasons to revisit:** If hub scale grows beyond personal use (e.g., dozens of concurrent integrations or long-lived SSE/WebSocket streams), replace the fixed 8-worker thread pool with an async HTTP server.

## 3. Desired vs. actual plugin state synchronization

- **Problem:** Previously, hub plugin toggles ignored RPC failures and were never re-pushed when a client reconnected or after a hub restart, leaving client and hub state out of sync.
- **Decision:**
  - Persist hub **desired** state in SQLite `device_plugins` (`desired_enabled`).
  - Track runtime **actual** and **sync** state (`Pending`, `Synced`, `LocalOverride`, `Failed(reason)`) in memory per `(device, plugin)` in `server/src/dashboard/plugins.rs`, resetting to `Pending` on disconnect (`mark_offline`).
  - Spawn `dashboard::plugins::spawn_sync(device)` immediately after `ACK` on initial connection and every reconnection in both Tokio and `--threaded` modes.
  - Surface explicit sync status badges (`synced:on`, `synced:off`, `local-disabled`, `sync-failed`, `pending`) along with `data-actual` and `data-local` attributes in the dashboard.
- **Alternatives considered:**
  - Pushing plugin policy inside the binary `DEVICE`/`ACK` handshake — deferred to keep the core pairing/auth wire format minimal and reuse the authenticated JSON RPC channel.
- **Evidence:** Verified in `scripts/milestone25.py` across both client restarts and server restarts, plus explicit `sync-failed` reporting when toggling a plugin on a frozen device, in both Tokio and `--threaded` modes.
- **Reasons to revisit:** If many plugins are added per device, batching sync into a single `sync_plugins` RPC frame will reduce connect-time round trips.
