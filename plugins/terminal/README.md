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
- **Blocking only:** Long-running background jobs / streaming output are deferred to a follow-up.
