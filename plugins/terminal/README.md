# SMH `terminal` Plugin (`smh-plugin-terminal`)

Minimal, default-disabled, cross-platform stdio JSON-RPC plugin for running bounded blocking development commands (`git`, `cargo`, scripts, filesystem commands) over SMH `call_plugin_tool`.

## Local Opt-In Controls
- `SMH_TERMINAL_ENABLE=1` (required): Local operator opt-in gate. Unset or `0` fails closed.
- `SMH_TERMINAL_ROOT=<dir>` (recommended): Default working directory and canonical `cwd` boundary for `run_command`.
- `SMH_PLUGIN_TIMEOUT_MS=<ms>` (on `smh-client`): Set higher than the default `15000` ms (e.g. `120000`) when running longer `cargo build`/`cargo test` commands.

## Operation: `run_command`
Arguments:
- `command` (string, required): Command string to execute (`1..=16384` bytes, no NUL bytes).
- `cwd` (string, optional): Working directory (defaults to `SMH_TERMINAL_ROOT` if set, otherwise current directory). When `SMH_TERMINAL_ROOT` is set, relative paths resolve against it and canonical `cwd` must stay inside it.
- `shell` (string, optional):
  - Windows: `"powershell"` (default, `powershell.exe -NoProfile -NonInteractive -Command`), `"cmd"` (`cmd.exe /d /s /c`), `"pwsh"`.
  - Linux/Unix: `"sh"` (default, `/bin/sh -c`), `"bash"` (`bash -c`).
- `timeout_ms` (integer, optional): Default `30000`, allowed `100..=240000`.
- `max_output_bytes` (integer, optional): Per-stream cap for `stdout` and `stderr`; default `16000`, allowed `256..=24000` (keeps total JSON-RPC payload under the 64 KiB hub-client frame limit while preserving head + tail of build/test errors).

Result fields:
- `status`: `"ok"` (exit code 0), `"failed"` (non-zero exit), or `"timed_out"`.
- `exit_code`: integer exit code or `null` on timeout/signal termination.
- `timed_out`, `duration_ms`, `shell`, `cwd`, `stdout`, `stderr`, `stdout_truncated`, `stderr_truncated`, `stdout_bytes`, `stderr_bytes`.

## Platform Behavior & Limitations
- **Not a sandbox:** `cwd` and `SMH_TERMINAL_ROOT` constrain the initial working directory only; commands run with the local user's OS permissions and can still reference external paths or tools. Enable only for locally approved development sessions and narrow authenticated integrations.
- **No interactive stdin:** `stdin` is attached to null so interactive prompts fail fast instead of hanging.
- **Timeout termination:** On Windows, timeout uses `taskkill /PID <pid> /T /F` (with `child.kill()` fallback) to terminate only the spawned child tree. On Unix, the child is placed in its own process group (`process_group(0)`) and terminated via `kill -TERM -<pgid>` / `kill -KILL -<pgid>` (with `child.kill()` fallback) without affecting unrelated processes.
- **Blocking only:** Long-running background jobs / streaming output are deferred to a follow-up.
