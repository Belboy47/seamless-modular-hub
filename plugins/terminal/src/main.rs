//! SMH external stdio JSON-RPC plugin: `terminal`
//!
//! Default-disabled, cross-platform bounded blocking command runner for authorized
//! development sessions. `cwd` / `SMH_TERMINAL_ROOT` guards the initial working
//! directory only and is NOT an OS sandbox.

mod jobs;

use serde_json::{json, Value};
use std::collections::VecDeque;
use std::env;
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::process::CommandExt;

pub const MAX_COMMAND_BYTES: usize = 16_384;
pub const DEFAULT_TIMEOUT_MS: u64 = 15_000;
pub const MIN_TIMEOUT_MS: u64 = 100;
/// Bounded below hub `IDLE` (60s) and `SMH_RPC_TIMEOUT_MS` max (55s).
pub const MAX_TIMEOUT_MS: u64 = 50_000;
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 12_000;
pub const MIN_MAX_OUTPUT_BYTES: usize = 256;
pub const MAX_MAX_OUTPUT_BYTES: usize = 20_000;
/// Hard serialized-JSON cap to stay safely below the 64 KiB hub-client `MAX_RPC_BYTES` frame limit
/// even when stdout/stderr contain heavy JSON escaping (quotes, backslashes, control chars).
pub(crate) const MAX_SERIALIZED_RESULT_BYTES: usize = 56_000;
const POLL_INTERVAL: Duration = Duration::from_millis(10);
pub(crate) const PIPE_JOIN_GRACE: Duration = Duration::from_millis(500);
const REAP_GRACE: Duration = Duration::from_secs(1);

#[derive(Debug, Clone)]
pub(crate) struct LocalConfig {
    pub(crate) enabled: bool,
    pub(crate) root: Option<PathBuf>,
    config_errors: Vec<String>,
}

impl LocalConfig {
    fn from_env() -> Self {
        Self::from_raw(
            env::var("SMH_TERMINAL_ENABLE").ok().as_deref(),
            env::var("SMH_TERMINAL_ROOT").ok().as_deref(),
        )
    }

    pub(crate) fn from_raw(enable_raw: Option<&str>, root_raw: Option<&str>) -> Self {
        let mut config_errors = Vec::new();
        let enabled = match enable_raw.map(str::trim) {
            None | Some("") | Some("0") => false,
            Some("1") => true,
            Some(_) => {
                config_errors.push("malformed SMH_TERMINAL_ENABLE (expected '0' or '1')".into());
                false
            }
        };
        let root = match root_raw.map(str::trim).filter(|s| !s.is_empty()) {
            None => None,
            Some(raw) => match fs::canonicalize(raw) {
                Ok(p) if p.is_dir() => Some(p),
                Ok(_) => {
                    config_errors.push("SMH_TERMINAL_ROOT is not a directory".into());
                    None
                }
                Err(e) => {
                    config_errors.push(format!("SMH_TERMINAL_ROOT is missing or invalid: {e}"));
                    None
                }
            },
        };
        Self {
            enabled,
            root,
            config_errors,
        }
    }

    pub(crate) fn check_enabled(&self) -> Result<(), String> {
        if !self.config_errors.is_empty() {
            return Err(format!(
                "invalid local terminal plugin configuration (failing closed): {}",
                self.config_errors.join("; ")
            ));
        }
        if !self.enabled {
            return Err(
                "terminal plugin is disabled locally (set SMH_TERMINAL_ENABLE=1 for an authorized local dev session)"
                    .into(),
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ShellKind {
    #[cfg(windows)]
    PowerShell,
    #[cfg(windows)]
    Cmd,
    #[cfg(windows)]
    Pwsh,
    #[cfg(not(windows))]
    Sh,
    #[cfg(not(windows))]
    Bash,
}

impl ShellKind {
    pub(crate) fn canonical(self) -> &'static str {
        match self {
            #[cfg(windows)]
            Self::PowerShell => "powershell",
            #[cfg(windows)]
            Self::Cmd => "cmd",
            #[cfg(windows)]
            Self::Pwsh => "pwsh",
            #[cfg(not(windows))]
            Self::Sh => "sh",
            #[cfg(not(windows))]
            Self::Bash => "bash",
        }
    }

    pub(crate) fn resolve(requested: Option<&str>) -> Result<Self, String> {
        #[cfg(windows)]
        {
            match requested.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
                None | Some("") | Some("powershell") | Some("powershell.exe") => {
                    Ok(Self::PowerShell)
                }
                Some("cmd") | Some("cmd.exe") => Ok(Self::Cmd),
                Some("pwsh") | Some("pwsh.exe") => Ok(Self::Pwsh),
                Some(other) => Err(format!(
                    "unsupported shell '{other}' on Windows (expected 'powershell', 'cmd', or 'pwsh')"
                )),
            }
        }
        #[cfg(not(windows))]
        {
            match requested.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
                None | Some("") | Some("sh") | Some("/bin/sh") => Ok(Self::Sh),
                Some("bash") | Some("/bin/bash") => Ok(Self::Bash),
                Some(other) => Err(format!(
                    "unsupported shell '{other}' on Unix (expected 'sh' or 'bash')"
                )),
            }
        }
    }

    pub(crate) fn build_command(self, command_str: &str) -> Command {
        match self {
            #[cfg(windows)]
            Self::PowerShell => {
                let mut cmd = Command::new("powershell.exe");
                cmd.args(["-NoProfile", "-NonInteractive", "-Command", command_str]);
                cmd
            }
            #[cfg(windows)]
            Self::Cmd => {
                let mut cmd = Command::new("cmd.exe");
                cmd.args(["/d", "/s", "/c", command_str]);
                cmd
            }
            #[cfg(windows)]
            Self::Pwsh => {
                let mut cmd = Command::new("pwsh.exe");
                cmd.args(["-NoProfile", "-NonInteractive", "-Command", command_str]);
                cmd
            }
            #[cfg(not(windows))]
            Self::Sh => {
                let mut cmd = Command::new("/bin/sh");
                cmd.args(["-c", command_str]);
                cmd
            }
            #[cfg(not(windows))]
            Self::Bash => {
                let mut cmd = Command::new("bash");
                cmd.args(["-c", command_str]);
                cmd
            }
        }
    }
}

/// Bounded head+tail stream capture (O(max_bytes) memory) that preserves both
/// the beginning and end of compiler/test output when truncated.
struct BoundedCapture {
    max_bytes: usize,
    head_cap: usize,
    tail_cap: usize,
    head: Vec<u8>,
    tail: VecDeque<u8>,
    total_bytes: usize,
    truncated: bool,
}

impl BoundedCapture {
    fn new(max_bytes: usize) -> Self {
        let head_cap = (max_bytes * 2) / 5;
        let tail_cap = max_bytes.saturating_sub(head_cap);
        Self {
            max_bytes,
            head_cap,
            tail_cap,
            head: Vec::with_capacity(head_cap.min(4096)),
            tail: VecDeque::with_capacity(tail_cap.min(4096)),
            total_bytes: 0,
            truncated: false,
        }
    }

    fn push(&mut self, chunk: &[u8]) {
        self.total_bytes = self.total_bytes.saturating_add(chunk.len());
        let mut idx = 0usize;
        if !self.truncated && self.head.len() < self.head_cap {
            let take = (self.head_cap - self.head.len()).min(chunk.len());
            self.head.extend_from_slice(&chunk[..take]);
            idx += take;
        }
        if idx < chunk.len() {
            for &b in &chunk[idx..] {
                if self.tail_cap == 0 {
                    self.truncated = true;
                    break;
                }
                if self.tail.len() == self.tail_cap {
                    self.tail.pop_front();
                    self.truncated = true;
                }
                self.tail.push_back(b);
            }
        }
    }

    fn finish(self) -> (String, usize, bool) {
        if !self.truncated {
            let mut combined = self.head;
            combined.extend(self.tail);
            return (
                String::from_utf8_lossy(&combined).into_owned(),
                self.total_bytes,
                false,
            );
        }
        let omitted = self
            .total_bytes
            .saturating_sub(self.head.len() + self.tail.len());
        let tail_vec: Vec<u8> = self.tail.into_iter().collect();
        let head_str = String::from_utf8_lossy(&self.head);
        let tail_str = String::from_utf8_lossy(&tail_vec);
        let formatted = format!("{head_str}\n... [truncated {omitted} bytes; max_output_bytes={}] ...\n{tail_str}", self.max_bytes);
        (formatted, self.total_bytes, true)
    }
}

fn spawn_pipe_reader<R: Read + Send + 'static>(
    mut reader: R,
    max_bytes: usize,
) -> mpsc::Receiver<(String, usize, bool)> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut cap = BoundedCapture::new(max_bytes);
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => cap.push(&buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        let _ = tx.send(cap.finish());
    });
    rx
}

pub(crate) fn strip_windows_verbatim_prefix(p: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = p.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            if rest.as_bytes().get(1) == Some(&b':') {
                return PathBuf::from(rest);
            }
        }
    }
    p.to_path_buf()
}

pub(crate) fn resolve_cwd(requested: Option<&str>, root: Option<&Path>) -> Result<PathBuf, String> {
    let candidate = match requested.map(str::trim).filter(|s| !s.is_empty()) {
        None => match root {
            Some(r) => r.to_path_buf(),
            None => env::current_dir()
                .map_err(|e| format!("failed to determine current directory: {e}"))?,
        },
        Some(raw) => {
            let p = PathBuf::from(raw);
            if p.is_absolute() {
                p
            } else if let Some(r) = root {
                r.join(p)
            } else {
                p
            }
        }
    };
    let canon = fs::canonicalize(&candidate)
        .map_err(|e| format!("working directory '{}' is invalid or missing: {e}", candidate.display()))?;
    if !canon.is_dir() {
        return Err(format!(
            "working directory '{}' is not a directory",
            canon.display()
        ));
    }
    if let Some(r) = root {
        if !canon.starts_with(r) {
            return Err(format!(
                "working directory '{}' is outside authorized SMH_TERMINAL_ROOT '{}'",
                canon.display(),
                r.display()
            ));
        }
    }
    Ok(canon)
}

pub(crate) fn wait_until(child: &mut Child, deadline: Instant) -> io::Result<Option<ExitStatus>> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Ok(None);
        }
        thread::sleep(POLL_INTERVAL.min(rem));
    }
}

pub(crate) fn terminate_child_tree(child: &mut Child) {
    let pid = child.id();
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = child.kill();
        let _ = wait_until(child, Instant::now() + REAP_GRACE);
    }
    #[cfg(unix)]
    {
        let pgid = format!("-{pid}");
        let _ = Command::new("/bin/kill")
            .args(["-TERM", &pgid])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if matches!(
            wait_until(child, Instant::now() + Duration::from_millis(150)),
            Ok(Some(_))
        ) {
            return;
        }
        let _ = Command::new("/bin/kill")
            .args(["-KILL", &pgid])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = child.kill();
        let _ = wait_until(child, Instant::now() + REAP_GRACE);
    }
}

fn handle_run_command(cfg: &LocalConfig, args: &Value) -> Result<Value, String> {
    cfg.check_enabled()?;

    let command_str = args
        .get("command")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing required string 'command'".to_string())?;
    if command_str.trim().is_empty() {
        return Err("command must not be empty".into());
    }
    if command_str.len() > MAX_COMMAND_BYTES {
        return Err(format!(
            "command exceeds maximum length ({MAX_COMMAND_BYTES} bytes)"
        ));
    }
    if command_str.bytes().any(|b| b == 0) {
        return Err("command must not contain NUL bytes".into());
    }

    let shell = ShellKind::resolve(args.get("shell").and_then(Value::as_str))?;
    let cwd = resolve_cwd(args.get("cwd").and_then(Value::as_str), cfg.root.as_deref())?;

    let timeout_ms = args
        .get("timeout_ms")
        .and_then(Value::as_u64)
        .unwrap_or(DEFAULT_TIMEOUT_MS);
    if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&timeout_ms) {
        return Err(format!(
            "timeout_ms must be between {MIN_TIMEOUT_MS} and {MAX_TIMEOUT_MS}"
        ));
    }

    let max_output_bytes = args
        .get("max_output_bytes")
        .and_then(Value::as_u64)
        .map(|v| v as usize)
        .unwrap_or(DEFAULT_MAX_OUTPUT_BYTES);
    if !(MIN_MAX_OUTPUT_BYTES..=MAX_MAX_OUTPUT_BYTES).contains(&max_output_bytes) {
        return Err(format!(
            "max_output_bytes must be between {MIN_MAX_OUTPUT_BYTES} and {MAX_MAX_OUTPUT_BYTES}"
        ));
    }

    let started = Instant::now();
    let exec_cwd = strip_windows_verbatim_prefix(&cwd);
    let mut cmd = shell.build_command(command_str);
    cmd.current_dir(&exec_cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        cmd.process_group(0);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn shell '{}': {e}", shell.canonical()))?;

    let stdout_rx = child
        .stdout
        .take()
        .map(|r| spawn_pipe_reader(r, max_output_bytes));
    let stderr_rx = child
        .stderr
        .take()
        .map(|r| spawn_pipe_reader(r, max_output_bytes));

    let deadline = started + Duration::from_millis(timeout_ms);
    let mut timed_out = false;
    let exit_status = match wait_until(&mut child, deadline) {
        Ok(Some(status)) => Some(status),
        Ok(None) => {
            timed_out = true;
            terminate_child_tree(&mut child);
            None
        }
        Err(e) => {
            terminate_child_tree(&mut child);
            return Err(format!("failed while waiting for child process: {e}"));
        }
    };

    let (stdout, stdout_bytes, stdout_truncated) = stdout_rx
        .and_then(|rx| rx.recv_timeout(PIPE_JOIN_GRACE).ok())
        .unwrap_or_default();
    let (stderr, stderr_bytes, stderr_truncated) = stderr_rx
        .and_then(|rx| rx.recv_timeout(PIPE_JOIN_GRACE).ok())
        .unwrap_or_default();

    let duration_ms = started.elapsed().as_millis() as u64;
    let exit_code = exit_status.and_then(|s| s.code());
    let status = if timed_out {
        "timed_out"
    } else if exit_code == Some(0) {
        "ok"
    } else {
        "failed"
    };

    let mut result = json!({
        "status": status,
        "exit_code": exit_code,
        "timed_out": timed_out,
        "duration_ms": duration_ms,
        "shell": shell.canonical(),
        "cwd": exec_cwd.to_string_lossy(),
        "stdout": stdout,
        "stderr": stderr,
        "stdout_truncated": stdout_truncated,
        "stderr_truncated": stderr_truncated,
        "stdout_bytes": stdout_bytes,
        "stderr_bytes": stderr_bytes
    });
    enforce_serialized_budget(&mut result);
    Ok(result)
}

fn trim_string_for_json_budget(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let head_end = s.floor_char_boundary(max_bytes / 3);
    let tail_budget = max_bytes.saturating_sub(head_end).saturating_sub(64);
    let tail_start = s.ceil_char_boundary(s.len().saturating_sub(tail_budget));
    format!(
        "{}\n... [trimmed to fit 64 KiB RPC frame] ...\n{}",
        &s[..head_end],
        &s[tail_start..]
    )
}

fn enforce_serialized_budget(result: &mut Value) {
    let serialized_len = serde_json::to_vec(result).map(|v| v.len()).unwrap_or(0);
    if serialized_len <= MAX_SERIALIZED_RESULT_BYTES {
        return;
    }
    for (field, flag) in [
        ("stdout", "stdout_truncated"),
        ("stderr", "stderr_truncated"),
    ] {
        if let Some(s) = result.get(field).and_then(Value::as_str).map(str::to_string) {
            if s.len() > 8_000 {
                result[field] = Value::String(trim_string_for_json_budget(&s, 8_000));
                result[flag] = Value::Bool(true);
            }
        }
    }
}

fn handle_op(cfg: &LocalConfig, op: &str, args: &Value) -> Result<Value, String> {
    match op {
        "init" => Ok(json!({
            "initialized": true,
            "enabled_locally": cfg.enabled,
            "root_configured": cfg.root.is_some()
        })),
        "health" => Ok(json!({
            "status": "healthy",
            "detail": format!(
                "terminal ready (enabled_locally={}, root_configured={})",
                cfg.enabled,
                cfg.root.is_some()
            )
        })),
        "shutdown" => Ok(json!({ "shutdown": true })),
        "run_command" => handle_run_command(cfg, args),
        "start_job" => jobs::handle_start_job(cfg, args, None),
        "job_status" => jobs::handle_job_status(cfg, args, None),
        "read_job_output" => jobs::handle_read_job_output(cfg, args, None),
        "cancel_job" => jobs::handle_cancel_job(cfg, args, None),
        "list_jobs" => jobs::handle_list_jobs(cfg, args, None),
        other => Err(format!("unsupported operation: {other}")),
    }
}

fn main() {
    let mut cli_args = env::args();
    let _bin = cli_args.next();
    if cli_args.next().as_deref() == Some("--internal-job-runner") {
        if let Some(dir) = cli_args.next() {
            if let Err(e) = jobs::run_job_runner(Path::new(&dir)) {
                let _ = writeln!(io::stderr(), "terminal job runner error: {e}");
                std::process::exit(1);
            }
        }
        return;
    }

    let mut line = String::new();
    if io::stdin().lock().read_line(&mut line).is_err() || line.trim().is_empty() {
        let _ = writeln!(
            io::stdout(),
            "{}",
            json!({ "ok": false, "error": "empty plugin request" })
        );
        return;
    }
    let req: Value = match serde_json::from_str(line.trim()) {
        Ok(v) => v,
        Err(e) => {
            let _ = writeln!(
                io::stdout(),
                "{}",
                json!({ "ok": false, "error": format!("invalid request JSON: {e}") })
            );
            return;
        }
    };
    let op = req.get("op").and_then(Value::as_str).unwrap_or("");
    let args = req.get("args").cloned().unwrap_or_else(|| json!({}));
    let cfg = LocalConfig::from_env();
    let resp = match handle_op(&cfg, op, &args) {
        Ok(result) => json!({ "ok": true, "result": result }),
        Err(error) => json!({ "ok": false, "error": error }),
    };
    let _ = writeln!(io::stdout(), "{resp}");
    let _ = io::stdout().flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enabled_tmp_cfg() -> LocalConfig {
        let tmp = env::temp_dir();
        LocalConfig::from_raw(Some("1"), Some(tmp.to_string_lossy().as_ref()))
    }

    #[test]
    fn fails_closed_when_disabled_locally() {
        let disabled = LocalConfig::from_raw(None, None);
        let err = handle_op(&disabled, "run_command", &json!({ "command": "echo hi" })).unwrap_err();
        assert!(err.contains("disabled locally"), "err={err}");

        let malformed = LocalConfig::from_raw(Some("yes"), None);
        let err2 =
            handle_op(&malformed, "run_command", &json!({ "command": "echo hi" })).unwrap_err();
        assert!(err2.contains("malformed SMH_TERMINAL_ENABLE"), "err={err2}");
    }

    #[test]
    fn enforces_workspace_root_boundary_and_defaults_cwd_to_root() {
        let root = env::temp_dir().join(format!("smh-term-root-{}", std::process::id()));
        let sub = root.join("sub");
        fs::create_dir_all(&sub).unwrap();
        let cfg = LocalConfig::from_raw(Some("1"), Some(root.to_string_lossy().as_ref()));

        // Omitted cwd defaults to root
        let default_cwd = resolve_cwd(None, cfg.root.as_deref()).unwrap();
        assert_eq!(default_cwd, fs::canonicalize(&root).unwrap());

        // Relative subdir inside root is allowed
        let rel_cwd = resolve_cwd(Some("sub"), cfg.root.as_deref()).unwrap();
        assert_eq!(rel_cwd, fs::canonicalize(&sub).unwrap());

        // Escaping root via parent traversal is denied
        let err = resolve_cwd(Some(".."), cfg.root.as_deref()).unwrap_err();
        assert!(err.contains("outside authorized SMH_TERMINAL_ROOT"), "err={err}");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn validates_shell_selection_and_bounds() {
        let cfg = enabled_tmp_cfg();
        assert!(handle_op(&cfg, "run_command", &json!({ "command": "   " }))
            .unwrap_err()
            .contains("must not be empty"));
        assert!(
            handle_op(&cfg, "run_command", &json!({ "command": "echo ok", "shell": "zsh" }))
                .unwrap_err()
                .contains("unsupported shell")
        );
        assert!(handle_op(
            &cfg,
            "run_command",
            &json!({ "command": "echo ok", "timeout_ms": 10 })
        )
        .unwrap_err()
        .contains("timeout_ms"));
        assert!(handle_op(
            &cfg,
            "run_command",
            &json!({ "command": "echo ok", "max_output_bytes": 64 })
        )
        .unwrap_err()
        .contains("max_output_bytes"));
    }

    #[test]
    fn bounded_capture_preserves_head_and_tail_under_cap() {
        let mut cap = BoundedCapture::new(100);
        let payload = format!("HEADER-START-{}TAIL-END", "x".repeat(500));
        cap.push(payload.as_bytes());
        let (out, total, trunc) = cap.finish();
        assert!(trunc);
        assert_eq!(total, payload.len());
        assert!(out.starts_with("HEADER-START-"));
        assert!(out.ends_with("TAIL-END"));
        assert!(out.contains("truncated"));
    }

    #[test]
    fn runs_blocking_command_captures_stdout_stderr_and_exit_code() {
        let cfg = enabled_tmp_cfg();

        #[cfg(windows)]
        let ok_cmd = "Write-Output 'hello-out'; [Console]::Error.WriteLine('hello-err')";
        #[cfg(not(windows))]
        let ok_cmd = "echo hello-out; echo hello-err >&2";

        let res = handle_op(&cfg, "run_command", &json!({ "command": ok_cmd })).unwrap();
        assert_eq!(res["status"], "ok");
        assert_eq!(res["exit_code"], 0);
        assert_eq!(res["timed_out"], false);
        assert!(res["stdout"].as_str().unwrap().contains("hello-out"));
        assert!(res["stderr"].as_str().unwrap().contains("hello-err"));

        #[cfg(windows)]
        let fail_cmd = "[Console]::Error.WriteLine('build-fail-detail'); exit 7";
        #[cfg(not(windows))]
        let fail_cmd = "echo build-fail-detail >&2; exit 7";

        let fail_res = handle_op(&cfg, "run_command", &json!({ "command": fail_cmd })).unwrap();
        assert_eq!(fail_res["status"], "failed");
        assert_eq!(fail_res["exit_code"], 7);
        assert_eq!(fail_res["timed_out"], false);
        assert!(fail_res["stderr"]
            .as_str()
            .unwrap()
            .contains("build-fail-detail"));
    }

    #[test]
    fn enforces_timeout_and_terminates_child_cleanly() {
        let cfg = enabled_tmp_cfg();

        #[cfg(windows)]
        let sleep_cmd = "Write-Output 'before-sleep'; Start-Sleep -Seconds 10";
        #[cfg(not(windows))]
        let sleep_cmd = "echo before-sleep; sleep 10";

        let started = Instant::now();
        let res = handle_op(
            &cfg,
            "run_command",
            &json!({ "command": sleep_cmd, "timeout_ms": 300 }),
        )
        .unwrap();
        assert_eq!(res["status"], "timed_out");
        assert_eq!(res["timed_out"], true);
        assert!(res["exit_code"].is_null());
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn supports_alternate_platform_shell_and_null_stdin() {
        let cfg = enabled_tmp_cfg();

        #[cfg(windows)]
        {
            let res = handle_op(
                &cfg,
                "run_command",
                &json!({ "command": "echo cmd-works", "shell": "cmd" }),
            )
            .unwrap();
            assert_eq!(res["status"], "ok");
            assert_eq!(res["shell"], "cmd");
            assert!(res["stdout"].as_str().unwrap().contains("cmd-works"));
        }
        #[cfg(not(windows))]
        {
            let res = handle_op(
                &cfg,
                "run_command",
                &json!({ "command": "read line || echo stdin-eof", "shell": "sh" }),
            )
            .unwrap();
            assert_eq!(res["status"], "ok");
            assert!(res["stdout"].as_str().unwrap().contains("stdin-eof"));
        }
    }
}
