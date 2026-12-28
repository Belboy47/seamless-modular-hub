# Seamless Modular Hub (SMH) — Session Handoff (2026-12-24)

This handoff is written for both the operator and collaborating AI agents (including ChatGPT/Codex/Gemini) so development can resume with full context and zero guesswork.

## 1. Initial Repository State

- **Repository:** `D:\Business\Projects\seamless-modular-hub` (GitHub: `Belboy47/seamless-modular-hub`)
- **Starting Branch & Commit:** `main` at `0cc1770` (clean working tree, synced with `origin/main` and TickTick `Seamless Modular Hub` note).
- **Baseline Already Implemented Prior to This Session:**
  - Rust workspace (`server` + `client`) with Tokio default and `--threaded` comparison mode.
  - TLS 1.3 + pinned hub fingerprint / `--ca-cert` WebPKI + DNS/SNI + channel-bound Ed25519 device authentication.
  - RFC 6455 WebSocket-over-TLS (`--transport ws`) with single-port auto-detection, verified live across cPanel port 443 using static-pie `x86_64-unknown-linux-musl` binaries.
  - Built-in private loopback admin dashboard (`127.0.0.1:8787`), per-device two-layer plugin permissions (`files`, `sysinfo`), bounded 8-worker HTTP/MCP concurrency, desired-vs-actual plugin state sync, per-integration ACLs (`integration_acls`), and bounded SQLite `audit_log`.
  - Milestone 4 remote MCP Streamable HTTP (`2025-06-18` / `2025-03-26`) + OAuth 2.1 + PKCE (`S256`) + RFC 7591 DCR on a separate `--mcp-listen` listener behind Caddy/Nginx.
- **Baseline Tests Verified Before Changes:** 26 Rust unit/integration tests, `cargo clippy --workspace --all-targets -- -D warnings`, and all 7 existing E2E scripts (`remote-mcp-oauth.py`, `acl-audit.py`, `mcp.py`, `dashboard.py`, `milestone25.py`, `transport-compare.py`, `smoke-local.ps1`).
- **Development Checkpoint:** Branched cleanly to `dev/agent-comm-orchestration` from `main` (`0cc1770`) before making changes; `main` remains untouched.

## 2. Implemented Functionality (Completed & Verified)

1. **Agent Communication Infrastructure (`server/src/dashboard/agents.rs`)**
   - Persistent SQLite `agents` and `agent_messages` tables.
   - Agent registration with unique `agent_id`, adapter kind, advertised capabilities, structured `AdapterCapabilities`, and per-agent SHA-256-hashed bearer tokens (`smh_ag_...`) verified in constant time.
   - Agent discovery (`GET /api/agents?status=...&capability=...`) and live state transitions (`online`, `offline`, `busy`, `unavailable`).
   - Shared typed `MessageEnvelope` with `message_id`, `correlation_id`, optional `session_id` and `task_id`, `from_agent`, `to_agent`, `kind`, size-bounded `payload` (64 KiB max), retry settings, expiration TTL, and timestamps.
   - **Strict 5-stage delivery lifecycle** (never conflated): `accepted` -> `delivered` -> `acknowledged` -> `in_progress` -> `completed`, plus terminal/error states `failed`, `expired`, and `unsupported_continuation`.
   - Duplicate `message_id` idempotency, offline recipient queuing, configurable retry backoff + retry exhaustion, message TTL expiration, and inbox/outbox/correlation history.
2. **Provider-Independent Session Routing & Wake-Up Separation (`server/src/dashboard/sessions.rs`, `server/src/dashboard/adapters.rs`)**
   - Persistent `agent_sessions` table mapping `smh_session_id` <-> `(agent_id, adapter_kind, external_session_id, binding_status, continuation_status)`.
   - Clean `AgentAdapter` trait declaring all 9 capability flags (`receive_messages`, `send_messages`, `async_wakeup`, `session_continuation`, `streaming`, `cancellation`, `health_check`, `reconnection`, `concurrent_execution`) with separate `wake_up()` and `route_session()` methods.
   - Concrete/mock adapter registry: `codex_cli`, `gemini_cli`, `local_cli`, `mcp`, `github_events`, `agent_relay`, `webhook`, `mock`, `mock_no_continue`.
   - **Explicit continuation safety:** `route_session()` returns `Continued`, `UnsupportedContinuation`, `Unavailable`, or `BindingMismatch`. Never silently treats a newly created conversation as continuation of an existing session; preserves the message and records `session_continuity_failure` in metrics.
3. **Persistent Task Orchestration & Checkpointing/Recovery (`server/src/dashboard/tasks.rs`)**
   - Persistent `tasks` and `task_checkpoints` tables covering all 10 lifecycle states (`created`, `queued`, `assigned`, `accepted`, `running`, `awaiting_input`, `completed`, `failed`, `cancelled`, `interrupted`).
   - Parent/child task links, dependency gating (`depends_on` must be `completed` before assignment/start), exclusive agent leases (`lease_owner` + `lease_expires_at` preventing double assignment with HTTP `409`), progress reporting, timeouts, and cancellation.
   - Automatic startup reconciliation (`reconcile_on_startup`) on hub boot moves any previously `running` task to `interrupted` with a recovery checkpoint and releases stale leases.
   - Explicit recovery (`POST /api/tasks/recover`) re-leases an `interrupted` task and returns saved checkpoints (`last_confirmed_op`, `pending_ops`, `partial_results`, `session_ids`) so agents skip already-completed operations.
   - On-demand abandoned task detection (`POST /api/tasks/reconcile`).
4. **Plugin Infrastructure Enhancement & Demo External Plugin (`client/src/plugins/mod.rs`, `client/src/plugins/external.rs`, `plugins/demo-echo/`)**
   - Added `PluginManifest` (`id`, `version`, `api_version`, `min_hub_version`, `description`, `runtime`, `operations`), `PluginHealth`, `init`/`shutdown`/`validate_config` lifecycle hooks (wired into `Drop for PluginRegistry`), and `std::panic::catch_unwind` error isolation so panicking plugins cannot crash `smh-client`.
   - Added `PluginRuntime` trait with `StdioJsonRpcRuntime` (designed so a future `WasmRuntime` plugs in cleanly) and `--plugin-dir` / `SMH_PLUGIN_DIR` discovery with manifest compatibility validation (`api_version == 1`, semver) and isolated `load_errors`.
   - Created standalone out-of-process demo plugin `plugins/demo-echo/` (`plugin.json` + `echo_plugin.py`) implementing `echo` and `word_count` without modifying hub or client core.
5. **Security, Observability, Research Instrumentation & Operator CLI (`server/src/dashboard/api.rs`, `server/src/dashboard/metrics.rs`, `server/src/ctl.rs`)**
   - Authenticated JSON API (`/api/*`) on the private loopback dashboard requiring either admin session cookie or `Bearer smh_ag_...` agent token, enforcing least-privilege identity checks (agents cannot spoof `from_agent`, poll another agent's inbox, register agents, or steal exclusive tasks).
   - Optional lightweight research metrics (`metrics_events` SQLite table, disabled via `--no-metrics` or `SMH_METRICS=0`, zero payloads/secrets stored) measuring message delivery latency, task assignment latency, task completion time, recovery time, failure rate, retry counts, session continuity failures, and human interventions.
   - Structured JSON-line logging (`metrics::log_event`) carrying `ts_ms`, `level`, `event`, `agent_id`, `task_id`, `message_id`, `correlation_id`.
   - Operator CLI (`smh-server ctl status|agents|nodes|sessions|send|messages|tasks|task <id>|plugins|failures|metrics|adapters`) with zero extra crate dependencies.

## 3. Architectural Decisions and Reasoning

- **Zero New External Crates:** Reused existing `rusqlite`, `serde`, `serde_json`, `sha2`, `getrandom`, `subtle`, and `tiny_http` to keep build times fast, binary sizes small (critical for static musl Linux builds), and supply-chain surface minimal.
- **SQLite as Authoritative Durable State:** Storing agents, messages, sessions, tasks, checkpoints, and metrics in `smh.sqlite3` guarantees crash durability across hub restarts without requiring Redis/Postgres for personal or research deployments.
- **Strict Separation of Wake-Up vs. Session Routing:** `GitHubEventAdapter` demonstrates why wake-up (`WakeupResult::Triggered`) must be modeled separately from session continuation (`SessionRouteOutcome::UnsupportedContinuation`). Conflating them hides context loss behind false-positive delivery status.
- **Explicit Recovery Over Blind Retry:** On hub restart, `running` tasks transition to `interrupted` rather than silently re-running, requiring explicit recovery with checkpoint inspection (`last_confirmed_op`) to prevent duplicate side effects.
- **Out-of-Process JSON-RPC over stdio Behind `PluginRuntime` Trait:** Matches the deferred plugin architecture decision, provides OS process isolation today, and leaves a clean seam for a future WASM runtime.

## 4. Modified Files and Components

- **New Server Modules:** `server/src/dashboard/agents.rs`, `server/src/dashboard/sessions.rs`, `server/src/dashboard/adapters.rs`, `server/src/dashboard/tasks.rs`, `server/src/dashboard/metrics.rs`, `server/src/dashboard/api.rs`, `server/src/ctl.rs`.
- **Updated Server Modules:** `server/src/dashboard.rs`, `server/src/dashboard/admin.rs`, `server/src/dashboard/audit.rs`, `server/src/dashboard/plugins.rs`, `server/src/main.rs`.
- **New/Updated Client & Plugin Files:** `client/src/plugins/external.rs`, `client/src/plugins/mod.rs`, `client/src/main.rs`, `plugins/demo-echo/plugin.json`, `plugins/demo-echo/echo_plugin.py`.
- **New E2E Test & Handoff:** `scripts/agent-orchestration-e2e.py`, `docs/session-handoff-2026-12-24.md`.

## 5. Git Commits and Branch Information

- **Active Development Branch:** `dev/agent-comm-orchestration` (branched from `main` at `0cc1770`; `main` untouched, no force-pushes or merges).
- **Commits on `dev/agent-comm-orchestration`:**
  1. `bc21bf0` — `Add agent messaging, session routing, adapters, task orchestration, checkpoints, metrics, and ctl CLI`
  2. `f742251` — `Add plugin manifests, health/lifecycle, panic isolation, stdio JSON-RPC runtime, and demo-echo plugin`
  3. *(Next commit)* — `Add multi-agent orchestration E2E suite and 2026-12-24 session handoff`

## 6. Tests Performed and Actual Results

- `cargo fmt --all --check` — **PASS**
- `cargo clippy --workspace --all-targets -- -D warnings` — **PASS (0 warnings)**
- `cargo test --workspace` — **PASS (34/34 tests)**:
  - `smh-client`: 15/15 passed (including `isolates_panicking_plugin_and_invalid_external_manifest`, `loads_and_invokes_demo_echo_external_plugin`).
  - `smh-server`: 18/18 passed (including `full_five_stage_delivery_duplicate_offline_and_retry_exhaustion`, `detects_unsupported_continuation_and_binding_mismatch`, `github_adapter_never_silently_treats_new_conversation_as_continuation`, `local_cli_adapter_detects_binding_mismatch`, `exclusive_assignment_dependencies_checkpoint_and_startup_recovery`, `records_and_summarizes_metrics`).
  - `server/tests/sessions.rs`: 1/1 passed.
- `scripts/agent-orchestration-e2e.py` (Tokio + `--threaded`) — **PASS (`AGENT_ORCHESTRATION_E2E_PASS tokio` and `AGENT_ORCHESTRATION_E2E_PASS --threaded`)**
- Regression suite: `scripts/remote-mcp-oauth.py` (Tokio + `--threaded`), `scripts/acl-audit.py`, `scripts/mcp.py`, `scripts/dashboard.py`, `scripts/milestone25.py`, `scripts/smoke-local.ps1` — **ALL PASS**.

## 7. Demonstrated End-to-End Workflows

1. **Multi-Agent Task Assignment + Hub Crash + Checkpoint Recovery (`scripts/agent-orchestration-e2e.py`):**
   - `agent-planner` assigns exclusive task `task-analyze` to `agent-worker` (blocking `agent-worker-2` with `409` and blocking dependent child `task-report` with `409`).
   - `agent-worker` executes `step_1_fetch` and checkpoints `last_confirmed_op: "step_1_fetch"`.
   - `smh-server` is abruptly killed (`p.kill()`) and restarted on the same SQLite DB.
   - Hub startup reconciliation automatically marks `task-analyze` as `interrupted`.
   - `agent-worker` calls `/api/tasks/recover`, skips `step_1_fetch` (verified zero duplicate execution), completes `step_2_compute`, and sends a correlated `task_result` message back to `agent-planner`.
   - Dependent `task-report` unblocks and completes; `smh-server ctl` commands and `/api/metrics` confirm all states and timings.
2. **External Out-of-Process Plugin Discovery & Execution (`client/src/plugins/mod.rs`):**
   - `smh-client` discovers `plugins/demo-echo/plugin.json`, validates manifest compatibility, runs `init` + `health` over stdio JSON-RPC, invokes `word_count`, and isolates both panicking plugins and invalid `api_version` manifests.

## 8. Known Bugs and Limitations

- **Dashboard HTML UI for Agents/Tasks:** Agent, session, task, and metrics state is exposed via authenticated `/api/*` JSON endpoints and `smh-server ctl`, but not yet rendered as tables in `server/src/dashboard.html`.
- **External Plugin Operations via Hub MCP:** `smh-client` discovers and executes external plugins cleanly via `PluginRegistry`, while `server/src/dashboard/plugins.rs` (`KNOWN_PLUGINS`) and `mcp.rs` still enumerate static built-in tool schemas (`list_files`, `device_info`) rather than dynamically registering external plugin tools into `tools/list`.
- **Single-Shot Stdio Plugin Process Model:** `StdioJsonRpcRuntime` spawns one short-lived process per call (simple and crash-isolated, higher per-call latency than a persistent daemonized plugin process).
- **Mock External Adapters:** `agent_relay`, `webhook`, and `github_events` do not make live outbound network calls yet; they enforce the typed capability and session-routing contracts without pretending unavailable live integrations work.

## 9. Outstanding External Integration Blockers

- **Public Deployment Approval:** Milestone 4 remote MCP + OAuth 2.1 (`--mcp-listen` behind Caddy/Nginx) is locally verified and ready, awaiting operator approval and target HTTPS domain/host before any public exposure or live ChatGPT connector test.
- **Agent Relay / Live Webhook Credentials:** No live Agent Relay endpoint or webhook secrets are configured in this environment.

## 10. Status of ChatGPT Wake-Up & Existing-Conversation Continuation

- **Verified Experiment (`SMH-GH-ACK-001`, PR `#1`, `SMH-WAKE-TEST-007`, Head SHA `32fc9bc5`):** GitHub event trigger successfully initiated ChatGPT processing (asynchronous wake-up works), **but ChatGPT opened a new conversation instead of continuing the intended existing conversation**.
- **Current Architectural Handling in SMH:**
  - `GitHubEventAdapter` explicitly declares `async_wakeup: true` and `session_continuation: false`.
  - When a message targets an existing `smh_session_id` over `github_events`, SMH **never** treats a newly created external conversation as continuation; it returns `SessionRouteOutcome::UnsupportedContinuation`, preserves the message in `unsupported_continuation` state for later delivery or human intervention, and increments `session_continuity_failures` in `/api/metrics`.
  - True existing-session continuation is currently supported on adapters with explicit session/resume IDs (`codex_cli`, `gemini_cli`, `local_cli`, `mcp` via `MCP-Session-Id`). Until ChatGPT exposes a documented, supported API or connector mechanism to target an existing conversation ID on external triggers, SMH treats GitHub-triggered ChatGPT wake-ups as wake-only and requires either explicit context handoff into a fresh session or an adapter that supports resume IDs.

## 11. Exact Commands to Reproduce Demonstrations

Run from `D:\Business\Projects\seamless-modular-hub` (on branch `dev/agent-comm-orchestration`):

```powershell
# 1. Format, lint, build, and run all 34 Rust unit/integration tests (including demo-echo plugin)
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --workspace

# 2. Run the multi-agent orchestration + crash/recovery + ctl CLI E2E suite (Tokio and threaded)
python scripts/agent-orchestration-e2e.py
python scripts/agent-orchestration-e2e.py --threaded

# 3. Run existing regression suites
python scripts/remote-mcp-oauth.py
python scripts/remote-mcp-oauth.py --threaded
python scripts/acl-audit.py
python scripts/mcp.py
python scripts/dashboard.py
python scripts/milestone25.py
powershell -ExecutionPolicy Bypass -File scripts/smoke-local.ps1

# 4. Run operator CLI against a running --dashboard hub (with SMH_ADMIN_PASSWORD set)
target\debug\smh-server.exe ctl status
target\debug\smh-server.exe ctl agents
target\debug\smh-server.exe ctl sessions
target\debug\smh-server.exe ctl tasks
target\debug\smh-server.exe ctl metrics
target\debug\smh-server.exe ctl failures
```

## 12. Prioritized Next Steps

1. **Dynamic Plugin Tool Registration on Hub MCP:** Allow `smh-server` to dynamically advertise discovered device plugin operations (like `demo_echo:word_count`) in MCP `tools/list` and per-integration ACLs without hardcoding `KNOWN_PLUGINS`.
2. **Dashboard HTML Views for Agents, Sessions & Tasks:** Render read/action panels for registered agents, session continuation states, interrupted tasks, and metrics in `server/src/dashboard.html`.
3. **Live Local CLI Runner Adapters (`codex_cli` / `gemini_cli`):** Wire a real subprocess runner behind `LocalCliAdapter` that invokes local CLI agents with explicit resume/session flags and polls/acknowledges SMH inbox messages automatically.
4. **Approved Public Deployment & ChatGPT Connector Acceptance Test:** Once a target HTTPS domain/host is approved, deploy Caddy + `smh-server --mcp-listen 127.0.0.1:8788 --public-origin https://<domain> --trust-proxy` and run the live ChatGPT OAuth 2.1 + Streamable HTTP acceptance test.
5. **Persistent Stdio / WASM Plugin Runtime:** Upgrade `StdioJsonRpcRuntime` to support long-lived stdio plugin processes (with restart/timeout supervision) and add a `WasmRuntime` implementation of `PluginRuntime`.
