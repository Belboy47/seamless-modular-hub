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
#[cfg(not(windows))]
use std::process::Child;
use std::process::{ChildStderr, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

#[cfg(windows)]
use process_wrap::std::{ChildWrapper, CommandWrap, CreationFlags, JobObject, KillOnDrop};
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

#[cfg(windows)]
pub(crate) type OwnedChild = Box<dyn ChildWrapper>;
#[cfg(not(windows))]
pub(crate) type OwnedChild = Child;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TerminateOutcome {
    pub(crate) verified_terminated: bool,
    pub(crate) exit_status: Option<ExitStatus>,
    pub(crate) signal_attempted: bool,
    pub(crate) detail: Option<String>,
    pub(crate) escaped_descendants_possible: bool,
}

pub(crate) fn spawn_owned_child(
    #[cfg_attr(windows, allow(unused_mut))] mut cmd: Command,
    create_no_window: bool,
) -> io::Result<OwnedChild> {
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut wrap = CommandWrap::from(cmd);
        if create_no_window {
            wrap.wrap(CreationFlags(CREATE_NO_WINDOW));
        }
        // Wrap JobObject inside KillOnDrop so dropping the handle closes the job
        // with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE and start_kill calls TerminateJobObject.
        wrap.wrap(JobObject);
        wrap.wrap(KillOnDrop);
        wrap.spawn()
    }
    #[cfg(unix)]
    {
        let _ = create_no_window;
        cmd.process_group(0);
        cmd.spawn()
    }
}

pub(crate) fn owned_child_id(child: &OwnedChild) -> u32 {
    child.id()
}

pub(crate) fn owned_child_take_stdout(child: &mut OwnedChild) -> Option<ChildStdout> {
    #[cfg(windows)]
    {
        child.stdout().take()
    }
    #[cfg(not(windows))]
    {
        child.stdout.take()
    }
}

pub(crate) fn owned_child_take_stderr(child: &mut OwnedChild) -> Option<ChildStderr> {
    #[cfg(windows)]
    {
        child.stderr().take()
    }
    #[cfg(not(windows))]
    {
        child.stderr.take()
    }
}

pub(crate) fn owned_child_try_wait(child: &mut OwnedChild) -> io::Result<Option<ExitStatus>> {
    child.try_wait()
}

pub(crate) fn wait_until(child: &mut OwnedChild, deadline: Instant) -> io::Result<Option<ExitStatus>> {
    loop {
        if let Some(status) = owned_child_try_wait(child)? {
            return Ok(Some(status));
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Ok(None);
        }
        thread::sleep(POLL_INTERVAL.min(rem));
    }
}

pub(crate) fn terminate_child_tree(child: &mut OwnedChild) -> TerminateOutcome {
    // Recheck natural exit before sending any termination signal so we never
    // overwrite a natural completion or signal an already-reaped PID/PGID.
    match owned_child_try_wait(child) {
        Ok(Some(status)) => {
            return TerminateOutcome {
                verified_terminated: true,
                exit_status: Some(status),
                signal_attempted: false,
                detail: None,
                escaped_descendants_possible: false,
            };
        }
        Ok(None) => {}
        Err(e) => {
            return TerminateOutcome {
                verified_terminated: false,
                exit_status: None,
                signal_attempted: false,
                detail: Some(format!("failed to check child status before termination: {e}")),
                escaped_descendants_possible: true,
            };
        }
    }

    #[cfg(windows)]
    {
        if let Err(e) = child.start_kill() {
            // Re-check once in case the job exited concurrently right before TerminateJobObject.
            if let Ok(Some(status)) = owned_child_try_wait(child) {
                return TerminateOutcome {
                    verified_terminated: true,
                    exit_status: Some(status),
                    signal_attempted: false,
                    detail: None,
                    escaped_descendants_possible: false,
                };
            }
            return TerminateOutcome {
                verified_terminated: false,
                exit_status: None,
                signal_attempted: true,
                detail: Some(format!("TerminateJobObject failed: {e}")),
                escaped_descendants_possible: true,
            };
        }
        match wait_until(child, Instant::now() + REAP_GRACE) {
            Ok(Some(status)) => TerminateOutcome {
                verified_terminated: true,
                exit_status: Some(status),
                signal_attempted: true,
                detail: None,
                escaped_descendants_possible: false,
            },
            Ok(None) => TerminateOutcome {
                verified_terminated: false,
                exit_status: None,
                signal_attempted: true,
                detail: Some(
                    "job object termination was requested but the job did not empty within reap grace"
                        .into(),
                ),
                escaped_descendants_possible: true,
            },
            Err(e) => TerminateOutcome {
                verified_terminated: false,
                exit_status: None,
                signal_attempted: true,
                detail: Some(format!("failed waiting for job object termination: {e}")),
                escaped_descendants_possible: true,
            },
        }
    }
    #[cfg(unix)]
    {
        // Keep the owned child leader UNREAPED through the entire TERM grace window
        // and final SIGKILL so its PID/PGID identity stays pinned in the kernel.
        // Reap the leader exactly once, bounded, after the final group signal.
        let pid = owned_child_id(child);
        // Guard against pgrp <= 1 (killpg(0, ..) would signal our own process group!).
        let pgid = i32::try_from(pid).ok().filter(|&p| p > 1);

        let killpg_checked = |pgrp: i32, sig: i32, label: &str| -> Option<String> {
            // SAFETY: pgrp > 1 is the PGID of our still-unreaped owned child leader
            // spawned with process_group(0), and sig is a valid POSIX signal constant.
            let rc = unsafe { libc::killpg(pgrp, sig) };
            if rc == 0 {
                return None;
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ESRCH) {
                // Process group already empty; not a signaling failure.
                return None;
            }
            Some(format!("{label} killpg({pgrp}) failed: {err}"))
        };

        let (term_err, kill_err, direct_kill_err) = if let Some(pgrp) = pgid {
            let t_err = killpg_checked(pgrp, libc::SIGTERM, "SIGTERM");
            // Preserve 150ms TERM grace WITHOUT calling try_wait() (which would reap
            // the leader and release PGID identity before final SIGKILL).
            thread::sleep(Duration::from_millis(150));
            // Leader is still unreaped here, so PGID identity remains pinned.
            let k_err = killpg_checked(pgrp, libc::SIGKILL, "SIGKILL");
            let d_err = if k_err.is_some() {
                child.kill().err().map(|e| format!("child.kill() failed: {e}"))
            } else {
                None
            };
            (t_err, k_err, d_err)
        } else {
            (
                Some(format!("refused unsafe killpg for invalid pid {pid}")),
                None,
                child.kill().err().map(|e| format!("child.kill() failed: {e}")),
            )
        };

        // Never claim whole-tree termination verified if group signaling failed,
        // even when the direct child leader reaped cleanly.
        let group_signal_failed = term_err.is_some() || kill_err.is_some() || pgid.is_none();

        // Reap the owned child exactly once, bounded. Never signal PGID after this point.
        match wait_until(child, Instant::now() + REAP_GRACE) {
            Ok(Some(status)) => TerminateOutcome {
                verified_terminated: !group_signal_failed,
                exit_status: Some(status),
                signal_attempted: true,
                detail: if group_signal_failed {
                    let sig_err = term_err
                        .or(kill_err)
                        .or(direct_kill_err)
                        .unwrap_or_else(|| "group signal error".into());
                    Some(format!(
                        "direct child leader reaped, but group signaling failed ({sig_err}); descendants may remain"
                    ))
                } else {
                    Some(
                        "owned process group signaled (SIGTERM, 150ms grace, SIGKILL) and leader reaped; descendants that called setsid() may remain"
                            .into(),
                    )
                },
                escaped_descendants_possible: true,
            },
            Ok(None) => TerminateOutcome {
                verified_terminated: false,
                exit_status: None,
                signal_attempted: true,
                detail: Some(format!(
                    "leader did not exit within reap grace after killpg SIGKILL ({})",
                    term_err
                        .or(kill_err)
                        .or(direct_kill_err)
                        .unwrap_or_else(|| "no signal error".into())
                )),
                escaped_descendants_possible: true,
            },
            Err(e) => TerminateOutcome {
                verified_terminated: false,
                exit_status: None,
                signal_attempted: true,
                detail: Some(format!(
                    "failed waiting for owned leader reap after SIGKILL: {e}"
                )),
                escaped_descendants_possible: true,
            },
        }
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

    let mut child = spawn_owned_child(cmd, false)
        .map_err(|e| format!("failed to spawn shell '{}': {e}", shell.canonical()))?;

    let stdout_rx = owned_child_take_stdout(&mut child)
        .map(|r| spawn_pipe_reader(r, max_output_bytes));
    let stderr_rx = owned_child_take_stderr(&mut child)
        .map(|r| spawn_pipe_reader(r, max_output_bytes));

    let deadline = started + Duration::from_millis(timeout_ms);
    let mut timed_out = false;
    let mut term_outcome: Option<TerminateOutcome> = None;
    let exit_status = match wait_until(&mut child, deadline) {
        Ok(Some(status)) => Some(status),
        Ok(None) => {
            let outcome = terminate_child_tree(&mut child);
            if !outcome.signal_attempted && outcome.exit_status.is_some() {
                // Child exited naturally just before timeout termination began.
                outcome.exit_status
            } else {
                timed_out = true;
                term_outcome = Some(outcome);
                None
            }
        }
        Err(e) => {
            let outcome = terminate_child_tree(&mut child);
            let suffix = outcome
                .detail
                .as_deref()
                .map(|d| format!("; cleanup: {d}"))
                .unwrap_or_default();
            return Err(format!("failed while waiting for child process: {e}{suffix}"));
        }
    };

    let (stdout, stdout_bytes, stdout_truncated, stdout_capture_incomplete) =
        resolve_pipe_capture(stdout_rx, PIPE_JOIN_GRACE);
    let (stderr, stderr_bytes, stderr_truncated, stderr_capture_incomplete) =
        resolve_pipe_capture(stderr_rx, PIPE_JOIN_GRACE);
    let capture_incomplete = stdout_capture_incomplete || stderr_capture_incomplete;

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
        "stderr_bytes": stderr_bytes,
        "stdout_capture_incomplete": stdout_capture_incomplete,
        "stderr_capture_incomplete": stderr_capture_incomplete
    });
    if capture_incomplete {
        result["capture_incomplete"] = json!(true);
    }
    if let Some(outcome) = term_outcome {
        result["termination_verified"] = json!(outcome.verified_terminated);
        result["escaped_descendants_possible"] = json!(outcome.escaped_descendants_possible);
        if let Some(detail) = outcome.detail {
            result["termination_detail"] = json!(detail);
        }
    }
    enforce_serialized_budget(&mut result);
    Ok(result)
}

/// Joins a synchronous command pipe reader within `grace`.
/// If the reader times out or disconnects before sending captured output,
/// returns an explicit `truncated = true` and `capture_incomplete = true`
/// marker instead of silently reporting clean empty output.
fn resolve_pipe_capture(
    rx: Option<mpsc::Receiver<(String, usize, bool)>>,
    grace: Duration,
) -> (String, usize, bool, bool) {
    let Some(rx) = rx else {
        return (String::new(), 0, false, false);
    };
    match rx.recv_timeout(grace) {
        Ok((text, bytes, truncated)) => (text, bytes, truncated, false),
        Err(_) => (String::new(), 0, true, true),
    }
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

    #[test]
    fn resolve_pipe_capture_marks_timeout_and_disconnect_incomplete() {
        let (tx_ok, rx_ok) = mpsc::channel();
        tx_ok.send(("hello".to_string(), 5, false)).unwrap();
        assert_eq!(
            resolve_pipe_capture(Some(rx_ok), Duration::from_millis(50)),
            ("hello".to_string(), 5, false, false)
        );

        let (_tx_hold, rx_timeout) = mpsc::channel::<(String, usize, bool)>();
        assert_eq!(
            resolve_pipe_capture(Some(rx_timeout), Duration::from_millis(10)),
            (String::new(), 0, true, true)
        );

        let (tx_drop, rx_drop) = mpsc::channel::<(String, usize, bool)>();
        drop(tx_drop);
        assert_eq!(
            resolve_pipe_capture(Some(rx_drop), Duration::from_millis(10)),
            (String::new(), 0, true, true)
        );

        assert_eq!(
            resolve_pipe_capture(None, Duration::from_millis(10)),
            (String::new(), 0, false, false)
        );
    }
}
