# SMH `terminal` Plugin (`smh-plugin-terminal`)

Minimal, default-disabled, cross-platform stdio JSON-RPC plugin for running bounded blocking development commands (`git`, `cargo`, scripts, filesystem commands) over SMH `call_plugin_tool`.

## Local Opt-In Controls
- `SMH_TERMINAL_ENABLE=1` (required): Local operator opt-in gate. Unset or `0` fails closed.
- `SMH_TERMINAL_ROOT=<dir>` (recommended): Default working directory and canonical `cwd` boundary for `run_command`.
- `SMH_PLUGIN_TIMEOUT_MS=<ms>` (on `smh-client`): Set to `55000` (default `15000`) when enabling `terminal` so client timeout exceeds `run_command`'s `50000` ms maximum.
- `SMH_RPC_TIMEOUT_MS=<ms>` (on `smh-server`): Defaults to `5000` ms; optional override up to `55000` ms (safely below the hub's `60` s `IDLE` connection cap). Note: if the running hub binary predates `SMH_RPC_TIMEOUT_MS`, live RPC calls cap at `5000` ms, so pass a shorter `timeout_ms` (e.g. `4000`) on `run_command` until the hub is updated.

## Operation: `run_command`
Arguments:
- `command` (string, required): Command string to execute (`1..=16384` bytes, no NUL bytes).
- `cwd` (string, optional): Working directory (defaults to `SMH_TERMINAL_ROOT` if set, otherwise current directory). When `SMH_TERMINAL_ROOT` is set, relative paths resolve against it and canonical `cwd` must stay inside it.
- `shell` (string, optional):
  - Windows: `"powershell"` (default, `powershell.exe -NoProfile -NonInteractive -Command`), `"cmd"` (`cmd.exe /d /s /c`), `"pwsh"`.
  - Linux/Unix: `"sh"` (default, `/bin/sh -c`), `"bash"` (`bash -c`).
- `timeout_ms` (integer, optional): Default `15000`, allowed `100..=50000` (pass a shorter value such as `4000` when targeting a hub with the default 5s `RPC_TIMEOUT`).
- `max_output_bytes` (integer, optional): Per-stream cap for `stdout` and `stderr`; default `12000`, allowed `256..=20000`, with a final serialized JSON guard (`<= 56000` bytes) so responses never exceed the 64 KiB hub-client frame limit even under heavy JSON escaping while preserving head + tail of build/test errors.

Result fields:
- `status`: `"ok"` (exit code 0), `"failed"` (non-zero exit), or `"timed_out"`.
- `exit_code`: integer exit code or `null` on timeout/signal termination.
- `timed_out`, `duration_ms`, `shell`, `cwd`, `stdout`, `stderr`, `stdout_truncated`, `stderr_truncated`, `stdout_bytes`, `stderr_bytes`.

## Platform Behavior & Limitations
- **Not a sandbox:** `cwd` and `SMH_TERMINAL_ROOT` constrain the initial working directory only; commands run with the local user's OS permissions and can still reference external paths or tools. Enable only for locally approved development sessions and narrow authenticated integrations.
- **No interactive stdin:** `stdin` is attached to null so interactive prompts fail fast instead of hanging.
- **Timeout termination:** On Windows, timeout uses `taskkill /PID <pid> /T /F` (with `child.kill()` fallback) to terminate only the spawned child tree. On Unix, the child is placed in its own process group (`process_group(0)`) and terminated via `kill -TERM -<pgid>` / `kill -KILL -<pgid>` (with `child.kill()` fallback) without affecting unrelated processes.
- **Background jobs (`start_job`, `job_status`, `read_job_output`, `cancel_job`, `list_jobs`):**
  - Because `StdioJsonRpcRuntime` spawns a one-shot plugin process per RPC call, `start_job` spawns a detached local runner (`smh-plugin-terminal --internal-job-runner <job_dir>`) that owns the shell child process and streams stdout/stderr to durable files (`meta.json`, `stdout.log`, `stderr.log`, capped at 8 MiB per stream on disk) under `SMH_TERMINAL_JOB_DIR` (default `%LOCALAPPDATA%\smh-terminal-jobs` on Windows, `$XDG_STATE_HOME/smh-terminal-jobs` or `~/.local/state/smh-terminal-jobs` on Unix).
  - `start_job`: accepts `command`, optional `cwd`, `shell`, `timeout_ms` (default `600000`, allowed `1000..=3600000`), and optional `idempotency_key` (`1..=128` chars `[A-Za-z0-9._:-]`). Reusing an `idempotency_key` with the same `command`/`shell`/`cwd` returns the existing job (`deduplicated: true`) instead of spawning an orphaned duplicate; reusing it with different parameters fails closed.
  - `job_status`: returns `status` (`starting` | `running` | `ok` | `failed` | `timed_out` | `cancelled` | `lost`), `exit_code`, `duration_ms`, `runner_pid`, `child_pid`, and live `stdout_log_bytes` / `stderr_log_bytes`.
  - `read_job_output`: accepts `job_id`, optional `stream` (`"both"` default, `"stdout"`, `"stderr"`), `stdout_offset` / `stderr_offset` (or `offset` for single-stream reads), and `max_bytes` (`256..=20000`, default `12000`). Returns UTF-8-aligned incremental chunks with `next_stdout_offset` / `next_stderr_offset`, `stdout_has_more` / `stderr_has_more`, `has_more`, `done`, and `eof`, always bounded below the 64 KiB RPC frame limit (shrinking the returned slice and cursor accurately if JSON escaping expands the payload).
  - `cancel_job`: writes `cancel.req` and terminates the child process tree (`taskkill /PID <pid> /T /F` on Windows; `kill -TERM/-KILL -<pgid>` on Unix); idempotent on already-finished jobs.
  - `list_jobs`: lists newest-first job summaries with optional `status` filter (`active`, `finished`, or an exact status) and `limit` (`1..=50`, default `20`).
  - **Durability semantics:**
    - Survives plugin invocation exit: **Yes** (detached runner + on-disk logs/metadata).
    - Survives hub/client reconnect: **Yes** (local runner is independent of WebSocket/RPC).
    - Survives `smh-client` stop/restart: **Yes** (runner is in its own process group; restarting `smh-client` with the same job dir can still poll/read/cancel it).
    - Survives host reboot: **No** for live execution — stale `starting`/`running` jobs whose runner PID is gone are reconciled honestly to `"lost"`, while their on-disk logs and metadata remain readable.
