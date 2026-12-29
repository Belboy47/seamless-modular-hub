//! Durable background job lifecycle for the `terminal` plugin.
//!
//! Because SMH's `StdioJsonRpcRuntime` spawns a fresh plugin process per RPC call
//! and waits for it to exit, background jobs are executed by a detached child
//! invocation (`smh-plugin-terminal --internal-job-runner <job_dir>`) that owns
//! the shell subprocess and streams stdout/stderr to durable files on disk.
//!
//! Durability boundaries:
//! - Survives plugin invocation exit: YES (detached runner + disk logs/meta).
//! - Survives hub/client reconnect: YES (local runner is independent of WS/RPC).
//! - Survives `smh-client` stop/restart: YES (runner is in its own process group;
//!   restarting `smh-client` with the same job dir can still poll/read/cancel it).
//! - Survives host reboot: NO for live execution (reconciled honestly to `lost`
//!   when the runner PID is gone; historical logs/meta remain readable on disk).

use crate::{
    owned_child_id, owned_child_take_stderr, owned_child_take_stdout, owned_child_try_wait,
    resolve_cwd, spawn_owned_child, strip_windows_verbatim_prefix, terminate_child_tree,
    LocalConfig, ShellKind, TerminateOutcome, MAX_COMMAND_BYTES, MAX_MAX_OUTPUT_BYTES,
    MAX_SERIALIZED_RESULT_BYTES, MIN_MAX_OUTPUT_BYTES, PIPE_JOIN_GRACE,
};
use serde_json::{json, Value};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::process::CommandExt;
#[cfg(windows)]
use std::os::windows::process::CommandExt;

pub const DEFAULT_JOB_TIMEOUT_MS: u64 = 600_000; // 10 minutes
pub const MIN_JOB_TIMEOUT_MS: u64 = 1_000; // 1 second
pub const MAX_JOB_TIMEOUT_MS: u64 = 3_600_000; // 60 minutes
pub const DEFAULT_READ_BYTES: usize = 12_000;
pub const MAX_JOB_LOG_BYTES: u64 = 8 * 1024 * 1024; // 8 MiB per stream on disk
pub const DEFAULT_LIST_LIMIT: usize = 20;
pub const MAX_LIST_LIMIT: usize = 50;
const JOB_POLL_INTERVAL: Duration = Duration::from_millis(25);
const CANCEL_WAIT_GRACE: Duration = Duration::from_millis(1_500);
const MAX_IDEMPOTENCY_KEY_LEN: usize = 128;

static JOB_SEQ: AtomicU64 = AtomicU64::new(1);

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn resolve_job_root(override_dir: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(d) = override_dir {
        fs::create_dir_all(d)
            .map_err(|e| format!("failed to create job dir '{}': {e}", d.display()))?;
        return Ok(d.to_path_buf());
    }
    if let Ok(raw) = env::var("SMH_TERMINAL_JOB_DIR") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            fs::create_dir_all(&p)
                .map_err(|e| format!("failed to create SMH_TERMINAL_JOB_DIR '{}': {e}", p.display()))?;
            return Ok(p);
        }
    }
    let base = default_job_root();
    fs::create_dir_all(&base)
        .map_err(|e| format!("failed to create default job dir '{}': {e}", base.display()))?;
    Ok(base)
}

fn default_job_root() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(local) = env::var("LOCALAPPDATA") {
            let trimmed = local.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed).join("smh-terminal-jobs");
            }
        }
        env::temp_dir().join("smh-terminal-jobs")
    }
    #[cfg(not(windows))]
    {
        if let Ok(xdg) = env::var("XDG_STATE_HOME") {
            let trimmed = xdg.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed).join("smh-terminal-jobs");
            }
        }
        if let Ok(home) = env::var("HOME") {
            let trimmed = home.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed)
                    .join(".local")
                    .join("state")
                    .join("smh-terminal-jobs");
            }
        }
        env::temp_dir().join("smh-terminal-jobs")
    }
}

fn validate_job_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > 96 {
        return Err("job_id must be 1..=96 characters".into());
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err("job_id contains invalid characters".into());
    }
    Ok(())
}

fn validate_idempotency_key(key: &str) -> Result<(), String> {
    if key.is_empty() || key.len() > MAX_IDEMPOTENCY_KEY_LEN {
        return Err(format!(
            "idempotency_key must be 1..={MAX_IDEMPOTENCY_KEY_LEN} characters"
        ));
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(
            "idempotency_key may contain only ASCII letters, digits, '-', '_', '.', ':'".into(),
        );
    }
    Ok(())
}

fn hash_key_hex(s: &str) -> String {
    // Two independent 64-bit FNV-1a passes with distinct seeds -> 128-bit hex key.
    let mut h1: u64 = 0xcbf29ce484222325;
    let mut h2: u64 = 0x84222325cbf29ce4;
    for &b in s.as_bytes() {
        h1 ^= b as u64;
        h1 = h1.wrapping_mul(0x100000001b3);
        h2 = h2.wrapping_mul(0x100000001b3);
        h2 ^= (b as u64) ^ 0xa5;
    }
    format!("{h1:016x}{h2:016x}")
}

struct TempFileGuard {
    path: PathBuf,
    file: Option<File>,
    active: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf, file: File) -> Self {
        Self {
            path,
            file: Some(file),
            active: true,
        }
    }

    fn close_file(&mut self) {
        // Explicitly drop the OS handle before any rename or remove_file (required on Windows).
        let _ = self.file.take();
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        // Always close the handle before attempting remove_file, including on early Err or panic.
        let _ = self.file.take();
        if self.active {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Writes `bytes` exclusively to `tmp`, syncs file data before rename, closes the handle,
/// and atomically replaces `path` with bounded retry for transient Windows reader locks.
/// Never removes `tmp` if `create_new(true)` fails (so unowned/stale files stay intact).
/// Note: `file.sync_all()` flushes the file itself; without parent-directory fsync (Unix)
/// or filesystem transaction guarantees, full power-loss durability of the rename entry
/// is not guaranteed.
fn commit_bytes_with_tmp(path: &Path, bytes: &[u8], tmp: PathBuf) -> Result<(), (bool, String)> {
    let file = match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
    {
        Ok(f) => f,
        Err(e) => {
            let already_exists = e.kind() == io::ErrorKind::AlreadyExists;
            return Err((
                already_exists,
                format!("failed to create temp file '{}': {e}", tmp.display()),
            ));
        }
    };

    // Ownership established only after create_new succeeded.
    let mut guard = TempFileGuard::new(tmp.clone(), file);

    let write_sync_res = match guard.file.as_mut() {
        Some(f) => f.write_all(bytes).and_then(|()| f.sync_all()),
        None => Err(io::Error::other("temp file handle unexpectedly missing")),
    };
    // Always close handle before rename or cleanup on error.
    guard.close_file();
    if let Err(e) = write_sync_res {
        return Err((false, format!("failed to write/sync '{}': {e}", tmp.display())));
    }

    let mut last_err: Option<io::Error> = None;
    for attempt in 0..5 {
        match fs::rename(&tmp, path) {
            Ok(()) => {
                guard.disarm();
                return Ok(());
            }
            Err(e) => {
                last_err = Some(e);
                if attempt < 4 {
                    thread::sleep(Duration::from_millis(10));
                }
            }
        }
    }
    let err_msg = last_err
        .map(|e| e.to_string())
        .unwrap_or_else(|| "unknown error".to_string());
    Err((
        false,
        format!(
            "failed to atomically replace '{}' (previous contents preserved): {err_msg}",
            path.display()
        ),
    ))
}

fn write_json_atomic(path: &Path, val: &Value) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(val)
        .map_err(|e| format!("failed to serialize json: {e}"))?;
    let pid = std::process::id();
    for _ in 0..8 {
        let seq = JOB_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let tmp = path.with_extension(format!("tmp.{pid}.{seq}.{nanos}"));
        match commit_bytes_with_tmp(path, &bytes, tmp) {
            Ok(()) => return Ok(()),
            Err((true, _)) => {
                // AlreadyExists: do NOT remove `tmp`; retry with a fresh unique name.
                continue;
            }
            Err((false, msg)) => return Err(msg),
        }
    }
    Err(format!(
        "failed to allocate unique temp file for '{}' after 8 attempts",
        path.display()
    ))
}

fn read_json_file(path: &Path) -> Result<Value, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
    serde_json::from_str(&raw).map_err(|e| format!("invalid JSON in '{}': {e}", path.display()))
}

fn is_terminal_status(status: &str) -> bool {
    matches!(status, "ok" | "failed" | "timed_out" | "cancelled" | "lost")
}

#[cfg(windows)]
fn clear_std_handle_inheritance() {
    const STD_INPUT_HANDLE: u32 = (-10i32) as u32;
    const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;
    const STD_ERROR_HANDLE: u32 = (-12i32) as u32;
    const HANDLE_FLAG_INHERIT: u32 = 0x0000_0001;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(n_std_handle: u32) -> *mut std::ffi::c_void;
        fn SetHandleInformation(
            h_object: *mut std::ffi::c_void,
            dw_mask: u32,
            dw_flags: u32,
        ) -> i32;
    }
    unsafe {
        for which in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
            let h = GetStdHandle(which);
            if !h.is_null() && (h as isize) != -1 {
                SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0);
            }
        }
    }
}

#[cfg(windows)]
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut std::ffi::c_void;
        fn GetExitCodeProcess(handle: *mut std::ffi::c_void, exit_code: *mut u32) -> i32;
        fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return false;
        }
        let mut code: u32 = 0;
        let ok = GetExitCodeProcess(handle, &mut code);
        CloseHandle(handle);
        ok != 0 && code == STILL_ACTIVE
    }
}

#[cfg(unix)]
pub fn is_pid_alive(pid: u32) -> bool {
    let Some(pid) = libc::pid_t::try_from(pid).ok().filter(|&p| p > 0) else {
        return false;
    };
    let proc_stat = PathBuf::from(format!("/proc/{pid}/stat"));
    if let Ok(content) = fs::read_to_string(&proc_stat) {
        if let Some(rparen) = content.rfind(')') {
            let state = content[rparen + 1..].trim_start().as_bytes().first().copied();
            return state != Some(b'Z');
        }
        return true;
    }
    // SAFETY: pid is a checked strictly positive pid_t. Signal 0 does not
    // deliver a signal; it tests existence/permission for this one process.
    if unsafe { libc::kill(pid, 0) } == 0 {
        return true;
    }
    // EPERM and other uncertain failures are not evidence that the runner died.
    std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

fn read_runner_pid_file(job_dir: &Path) -> Option<u32> {
    fs::read_to_string(job_dir.join("runner.pid"))
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|&p| p > 0)
}

fn file_size(path: &Path) -> u64 {
    fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

/// Loads `meta.json`, reconciles stale `starting`/`running` states if the runner
/// PID is no longer alive (e.g. host reboot or external kill), and enriches with
/// live on-disk log byte counts.
fn load_and_reconcile_job(job_dir: &Path) -> Result<Value, String> {
    let meta_path = job_dir.join("meta.json");
    let mut meta = read_json_file(&meta_path)?;
    let status = meta
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_string();

    if !is_terminal_status(&status) {
        let runner_pid = meta
            .get("runner_pid")
            .and_then(Value::as_u64)
            .and_then(|p| u32::try_from(p).ok())
            .filter(|&p| p > 0)
            .or_else(|| read_runner_pid_file(job_dir));

        if let Some(rpid) = runner_pid {
            meta["runner_pid"] = json!(rpid);
            if !is_pid_alive(rpid) {
                // Re-read once in case the runner wrote final meta right before exiting.
                if let Ok(fresh) = read_json_file(&meta_path) {
                    if fresh
                        .get("status")
                        .and_then(Value::as_str)
                        .is_some_and(is_terminal_status)
                    {
                        meta = fresh;
                    } else {
                        let now = now_epoch_ms();
                        let started = meta
                            .get("started_at_ms")
                            .and_then(Value::as_u64)
                            .or_else(|| meta.get("created_at_ms").and_then(Value::as_u64))
                            .unwrap_or(now);
                        if job_dir.join("cancel.req").exists() {
                            // Runner exited/crashed without acknowledging cancel.req:
                            // report truthfully as 'lost' instead of falsely claiming 'cancelled'.
                            meta["status"] = json!("lost");
                            meta["cancelled"] = json!(false);
                            meta["cancel_requested"] = json!(true);
                            meta["cancel_acknowledged"] = json!(false);
                            meta["cancel_state"] = json!("unacknowledged_runner_lost");
                            meta["error"] = json!(
                                "job runner process is no longer alive while cancel request was pending (cancellation unacknowledged)"
                            );
                        } else {
                            meta["status"] = json!("lost");
                            meta["error"] = json!(
                                "job runner process is no longer alive (killed externally or host rebooted)"
                            );
                        }
                        meta["finished_at_ms"] = json!(now);
                        meta["duration_ms"] = json!(now.saturating_sub(started));
                        write_json_atomic(&meta_path, &meta).map_err(|e| format!("failed to persist reconciled metadata for '{}': {e}", job_dir.display()))?;
                    }
                }
            }
        }
    }

    let stdout_log_bytes = file_size(&job_dir.join("stdout.log"));
    let stderr_log_bytes = file_size(&job_dir.join("stderr.log"));
    meta["stdout_log_bytes"] = json!(stdout_log_bytes);
    meta["stderr_log_bytes"] = json!(stderr_log_bytes);
    if !is_terminal_status(meta.get("status").and_then(Value::as_str).unwrap_or("")) {
        let started = meta
            .get("started_at_ms")
            .and_then(Value::as_u64)
            .or_else(|| meta.get("created_at_ms").and_then(Value::as_u64))
            .unwrap_or_else(now_epoch_ms);
        meta["duration_ms"] = json!(now_epoch_ms().saturating_sub(started));
        if job_dir.join("cancel.req").exists() {
            meta["cancel_requested"] = json!(true);
            meta["cancel_acknowledged"] = json!(false);
            meta["cancel_state"] = json!("pending_unacknowledged");
        }
    }
    Ok(meta)
}

fn spawn_log_writer<R: Read + Send + 'static>(
    mut reader: R,
    log_path: PathBuf,
    max_disk_bytes: u64,
) -> mpsc::Receiver<(u64, bool)> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .ok();
        let mut total_bytes: u64 = 0;
        let mut written_bytes: u64 = 0;
        let mut truncated_on_disk = false;
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    total_bytes = total_bytes.saturating_add(n as u64);
                    if let Some(ref mut f) = file {
                        if written_bytes < max_disk_bytes {
                            let allow = ((max_disk_bytes - written_bytes) as usize).min(n);
                            if f.write_all(&buf[..allow]).is_ok() {
                                let _ = f.flush();
                                written_bytes = written_bytes.saturating_add(allow as u64);
                            }
                            if allow < n {
                                truncated_on_disk = true;
                            }
                        } else {
                            truncated_on_disk = true;
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        let _ = tx.send((total_bytes, truncated_on_disk));
    });
    rx
}

/// Executes a single background job inside `<job_dir>`. Invoked by the detached
/// runner process (`smh-plugin-terminal --internal-job-runner <job_dir>`).
pub fn run_job_runner(job_dir: &Path) -> Result<(), String> {
    let spec_path = job_dir.join("spec.json");
    let meta_path = job_dir.join("meta.json");
    let cancel_path = job_dir.join("cancel.req");
    let stdout_path = job_dir.join("stdout.log");
    let stderr_path = job_dir.join("stderr.log");

    let spec = read_json_file(&spec_path)?;
    let job_id = spec
        .get("job_id")
        .and_then(Value::as_str)
        .ok_or("spec missing job_id")?
        .to_string();
    let command_str = spec
        .get("command")
        .and_then(Value::as_str)
        .ok_or("spec missing command")?
        .to_string();
    let shell_name = spec
        .get("shell")
        .and_then(Value::as_str)
        .ok_or("spec missing shell")?
        .to_string();
    let cwd_str = spec
        .get("cwd")
        .and_then(Value::as_str)
        .ok_or("spec missing cwd")?
        .to_string();
    let timeout_ms = spec
        .get("timeout_ms")
        .and_then(Value::as_u64)
        .unwrap_or(DEFAULT_JOB_TIMEOUT_MS);
    let created_at_ms = spec
        .get("created_at_ms")
        .and_then(Value::as_u64)
        .unwrap_or_else(now_epoch_ms);
    let idempotency_key = spec.get("idempotency_key").cloned().unwrap_or(Value::Null);
    let runner_pid = std::process::id();

    let shell = ShellKind::resolve(Some(&shell_name))?;
    let exec_cwd = strip_windows_verbatim_prefix(Path::new(&cwd_str));

    if cancel_path.exists() {
        let now = now_epoch_ms();
        let cancelled_meta = json!({
            "job_id": job_id,
            "idempotency_key": idempotency_key,
            "status": "cancelled",
            "command": command_str,
            "shell": shell.canonical(),
            "cwd": cwd_str,
            "runner_pid": runner_pid,
            "child_pid": Value::Null,
            "created_at_ms": created_at_ms,
            "started_at_ms": now,
            "finished_at_ms": now,
            "duration_ms": 0,
            "timeout_ms": timeout_ms,
            "exit_code": Value::Null,
            "timed_out": false,
            "cancelled": true,
            "error": Value::Null,
            "stdout_bytes": 0,
            "stderr_bytes": 0,
            "stdout_truncated_on_disk": false,
            "stderr_truncated_on_disk": false
        });
        return write_json_atomic(&meta_path, &cancelled_meta);
    }

    let mut cmd = shell.build_command(&command_str);
    cmd.current_dir(&exec_cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let started = Instant::now();
    let started_at_ms = now_epoch_ms();
    let mut child = match spawn_owned_child(cmd, true) {
        Ok(c) => c,
        Err(e) => {
            let now = now_epoch_ms();
            let err_meta = json!({
                "job_id": job_id,
                "idempotency_key": idempotency_key,
                "status": "failed",
                "command": command_str,
                "shell": shell.canonical(),
                "cwd": cwd_str,
                "runner_pid": runner_pid,
                "child_pid": Value::Null,
                "created_at_ms": created_at_ms,
                "started_at_ms": started_at_ms,
                "finished_at_ms": now,
                "duration_ms": started.elapsed().as_millis() as u64,
                "timeout_ms": timeout_ms,
                "exit_code": Value::Null,
                "timed_out": false,
                "cancelled": false,
                "error": format!("failed to spawn shell '{}': {e}", shell.canonical()),
                "stdout_bytes": 0,
                "stderr_bytes": 0,
                "stdout_truncated_on_disk": false,
                "stderr_truncated_on_disk": false
            });
            if let Err(pe) = write_json_atomic(&meta_path, &err_meta) {
                return Err(format!("failed to spawn shell: {e}; also failed to persist failure metadata: {pe}"));
            }
            return Err(format!("failed to spawn shell: {e}"));
        }
    };

    let child_pid = owned_child_id(&child);
    let running_meta = json!({
        "job_id": job_id,
        "idempotency_key": idempotency_key,
        "status": "running",
        "command": command_str,
        "shell": shell.canonical(),
        "cwd": cwd_str,
        "runner_pid": runner_pid,
        "child_pid": child_pid,
        "created_at_ms": created_at_ms,
        "started_at_ms": started_at_ms,
        "finished_at_ms": Value::Null,
        "duration_ms": 0,
        "timeout_ms": timeout_ms,
        "exit_code": Value::Null,
        "timed_out": false,
        "cancelled": false,
        "error": Value::Null,
        "stdout_bytes": 0,
        "stderr_bytes": 0,
        "stdout_truncated_on_disk": false,
        "stderr_truncated_on_disk": false
    });
    if let Err(e) = write_json_atomic(&meta_path, &running_meta) {
        let outcome = terminate_child_tree(&mut child);
        let detail = outcome
            .detail
            .as_deref()
            .map(|d| format!("; cleanup: {d}"))
            .unwrap_or_default();
        return Err(format!(
            "failed to persist running metadata (termination attempted, verified={}{detail}): {e}",
            outcome.verified_terminated
        ));
    }

    let stdout_rx = owned_child_take_stdout(&mut child)
        .map(|r| spawn_log_writer(r, stdout_path, MAX_JOB_LOG_BYTES));
    let stderr_rx = owned_child_take_stderr(&mut child)
        .map(|r| spawn_log_writer(r, stderr_path, MAX_JOB_LOG_BYTES));

    let deadline = started + Duration::from_millis(timeout_ms);
    let mut timed_out = false;
    let mut cancel_attempted = false;
    let mut exit_status = None;
    let mut wait_err: Option<String> = None;
    let mut term_outcome: Option<TerminateOutcome> = None;

    loop {
        if cancel_path.exists() {
            // Always recheck natural exit before initiating cancellation so a
            // command that finished concurrently keeps its real exit status.
            match owned_child_try_wait(&mut child) {
                Ok(Some(status)) => {
                    exit_status = Some(status);
                    break;
                }
                Ok(None) => {}
                Err(e) => {
                    wait_err = Some(format!(
                        "failed to check child status before cancellation: {e}"
                    ));
                    break;
                }
            }
            let outcome = terminate_child_tree(&mut child);
            if !outcome.signal_attempted && outcome.exit_status.is_some() {
                // Child exited naturally just before termination signaled it.
                exit_status = outcome.exit_status;
            } else {
                cancel_attempted = true;
                term_outcome = Some(outcome);
            }
            break;
        }
        match owned_child_try_wait(&mut child) {
            Ok(Some(status)) => {
                exit_status = Some(status);
                break;
            }
            Ok(None) => {}
            Err(e) => {
                wait_err = Some(format!("failed while waiting for child process: {e}"));
                let outcome = terminate_child_tree(&mut child);
                term_outcome = Some(outcome);
                break;
            }
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            let outcome = terminate_child_tree(&mut child);
            if !outcome.signal_attempted && outcome.exit_status.is_some() {
                exit_status = outcome.exit_status;
            } else {
                timed_out = true;
                term_outcome = Some(outcome);
            }
            break;
        }
        thread::sleep(JOB_POLL_INTERVAL.min(rem));
    }

    let (stdout_bytes, stdout_truncated_on_disk, stdout_capture_incomplete) =
        resolve_job_log_capture(stdout_rx, &job_dir.join("stdout.log"), PIPE_JOIN_GRACE);
    let (stderr_bytes, stderr_truncated_on_disk, stderr_capture_incomplete) =
        resolve_job_log_capture(stderr_rx, &job_dir.join("stderr.log"), PIPE_JOIN_GRACE);
    let capture_incomplete = stdout_capture_incomplete || stderr_capture_incomplete;

    let finished_at_ms = now_epoch_ms();
    let duration_ms = started.elapsed().as_millis() as u64;
    let exit_code = exit_status.and_then(|s| s.code());
    let cancel_req_exists = cancel_path.exists();
    let classified = classify_runner_outcome(
        cancel_attempted,
        cancel_req_exists,
        timed_out,
        wait_err.as_deref(),
        exit_code,
        term_outcome.as_ref().map(|o| o.verified_terminated),
    );
    let final_error = wait_err.or_else(|| {
        term_outcome
            .as_ref()
            .filter(|o| !o.verified_terminated)
            .and_then(|o| o.detail.clone())
    });

    let mut final_meta = json!({
        "job_id": job_id,
        "idempotency_key": idempotency_key,
        "status": classified.status,
        "command": command_str,
        "shell": shell.canonical(),
        "cwd": cwd_str,
        "runner_pid": runner_pid,
        "child_pid": child_pid,
        "created_at_ms": created_at_ms,
        "started_at_ms": started_at_ms,
        "finished_at_ms": finished_at_ms,
        "duration_ms": duration_ms,
        "timeout_ms": timeout_ms,
        "exit_code": exit_code,
        "timed_out": timed_out,
        "cancelled": classified.cancelled,
        "cancel_requested": classified.cancel_requested,
        "cancel_acknowledged": classified.cancel_acknowledged,
        "cancel_state": classified.cancel_state,
        "error": final_error,
        "stdout_bytes": stdout_bytes,
        "stderr_bytes": stderr_bytes,
        "stdout_truncated_on_disk": stdout_truncated_on_disk,
        "stderr_truncated_on_disk": stderr_truncated_on_disk,
        "stdout_capture_incomplete": stdout_capture_incomplete,
        "stderr_capture_incomplete": stderr_capture_incomplete
    });
    if capture_incomplete {
        final_meta["capture_incomplete"] = json!(true);
    }
    if let Some(outcome) = term_outcome {
        final_meta["termination_verified"] = json!(outcome.verified_terminated);
        final_meta["escaped_descendants_possible"] = json!(outcome.escaped_descendants_possible);
        if let Some(detail) = outcome.detail {
            final_meta["termination_detail"] = json!(detail);
        }
    }
    write_json_atomic(&meta_path, &final_meta)
}

/// Joins a detached job log writer within `grace`.
/// If the writer channel times out or disconnects before reporting totals,
/// preserves the on-disk byte count and marks both `truncated_on_disk` and
/// `capture_incomplete` true instead of silently claiming complete capture.
fn resolve_job_log_capture(
    rx: Option<mpsc::Receiver<(u64, bool)>>,
    log_path: &Path,
    grace: Duration,
) -> (u64, bool, bool) {
    let Some(rx) = rx else {
        return (0, false, false);
    };
    match rx.recv_timeout(grace) {
        Ok((bytes, truncated)) => (bytes, truncated, false),
        Err(_) => (file_size(log_path), true, true),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RunnerOutcomeClassification {
    status: &'static str,
    cancelled: bool,
    cancel_requested: bool,
    cancel_acknowledged: bool,
    cancel_state: &'static str,
}

/// Pure truthful outcome classifier shared by `run_job_runner` and unit tests.
/// Only acknowledges `cancelled` when cancellation was actually initiated by the
/// runner AND termination of the owned handle was verified.
fn classify_runner_outcome(
    cancel_attempted: bool,
    cancel_req_exists: bool,
    timed_out: bool,
    wait_err: Option<&str>,
    exit_code: Option<i32>,
    termination_verified: Option<bool>,
) -> RunnerOutcomeClassification {
    if cancel_attempted {
        if termination_verified == Some(true) {
            RunnerOutcomeClassification {
                status: "cancelled",
                cancelled: true,
                cancel_requested: true,
                cancel_acknowledged: true,
                cancel_state: "acknowledged",
            }
        } else {
            RunnerOutcomeClassification {
                status: "failed",
                cancelled: false,
                cancel_requested: true,
                cancel_acknowledged: false,
                cancel_state: "termination_unverified",
            }
        }
    } else if timed_out {
        RunnerOutcomeClassification {
            status: "timed_out",
            cancelled: false,
            cancel_requested: cancel_req_exists,
            cancel_acknowledged: false,
            cancel_state: if cancel_req_exists {
                "exited_before_cancel"
            } else {
                "none"
            },
        }
    } else if wait_err.is_some() {
        RunnerOutcomeClassification {
            status: "failed",
            cancelled: false,
            cancel_requested: cancel_req_exists,
            cancel_acknowledged: false,
            cancel_state: if cancel_req_exists {
                "exited_before_cancel"
            } else {
                "none"
            },
        }
    } else if exit_code == Some(0) {
        RunnerOutcomeClassification {
            status: "ok",
            cancelled: false,
            cancel_requested: cancel_req_exists,
            cancel_acknowledged: false,
            cancel_state: if cancel_req_exists {
                "exited_before_cancel"
            } else {
                "none"
            },
        }
    } else {
        RunnerOutcomeClassification {
            status: "failed",
            cancelled: false,
            cancel_requested: cancel_req_exists,
            cancel_acknowledged: false,
            cancel_state: if cancel_req_exists {
                "exited_before_cancel"
            } else {
                "none"
            },
        }
    }
}

pub fn handle_start_job(
    cfg: &LocalConfig,
    args: &Value,
    job_root_override: Option<&Path>,
) -> Result<Value, String> {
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
    let exec_cwd = strip_windows_verbatim_prefix(&cwd);
    let cwd_str = exec_cwd.to_string_lossy().into_owned();

    let timeout_ms = args
        .get("timeout_ms")
        .and_then(Value::as_u64)
        .unwrap_or(DEFAULT_JOB_TIMEOUT_MS);
    if !(MIN_JOB_TIMEOUT_MS..=MAX_JOB_TIMEOUT_MS).contains(&timeout_ms) {
        return Err(format!(
            "timeout_ms must be between {MIN_JOB_TIMEOUT_MS} and {MAX_JOB_TIMEOUT_MS}"
        ));
    }

    let idempotency_key = match args.get("idempotency_key").and_then(Value::as_str) {
        None => None,
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                validate_idempotency_key(trimmed)?;
                Some(trimmed.to_string())
            }
        }
    };

    let job_root = resolve_job_root(job_root_override)?;
    let created_at_ms = now_epoch_ms();
    let seq = JOB_SEQ.fetch_add(1, Ordering::Relaxed);
    let job_id = format!("job-{created_at_ms}-{}-{seq}", std::process::id());

    let mut idem_marker_path: Option<PathBuf> = None;
    if let Some(ref key) = idempotency_key {
        let marker_path = job_root.join(format!("_idem_{}.json", hash_key_hex(key)));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&marker_path)
        {
            Ok(mut f) => {
                let payload = json!({
                    "job_id": job_id,
                    "idempotency_key": key,
                    "command": command_str,
                    "shell": shell.canonical(),
                    "cwd": cwd_str,
                    "created_at_ms": created_at_ms
                });
                let bytes = serde_json::to_vec(&payload)
                    .map_err(|e| format!("failed to serialize idempotency marker: {e}"))?;
                f.write_all(&bytes)
                    .and_then(|()| f.flush())
                    .map_err(|e| format!("failed to write idempotency marker: {e}"))?;
                idem_marker_path = Some(marker_path);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                // Retry hit existing idempotency marker. Verify spec matches and return existing job.
                let mut existing_marker = None;
                for _ in 0..5 {
                    if let Ok(v) = read_json_file(&marker_path) {
                        existing_marker = Some(v);
                        break;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                let marker = existing_marker
                    .ok_or_else(|| "existing idempotency marker is unreadable".to_string())?;
                let prev_cmd = marker.get("command").and_then(Value::as_str).unwrap_or("");
                let prev_shell = marker.get("shell").and_then(Value::as_str).unwrap_or("");
                let prev_cwd = marker.get("cwd").and_then(Value::as_str).unwrap_or("");
                if prev_cmd != command_str
                    || prev_shell != shell.canonical()
                    || prev_cwd != cwd_str
                {
                    return Err(format!(
                        "idempotency_key '{key}' was already used with a different command, shell, or cwd"
                    ));
                }
                let prev_id = marker
                    .get("job_id")
                    .and_then(Value::as_str)
                    .ok_or("existing idempotency marker missing job_id")?;
                let prev_dir = job_root.join(prev_id);
                let mut meta = load_and_reconcile_job(&prev_dir)?;
                meta["deduplicated"] = json!(true);
                return Ok(meta);
            }
            Err(e) => {
                return Err(format!("failed to create idempotency marker: {e}"));
            }
        }
    }

    let job_dir = job_root.join(&job_id);
    if let Err(e) = fs::create_dir_all(&job_dir) {
        if let Some(ref m) = idem_marker_path {
            let _ = fs::remove_file(m);
        }
        return Err(format!("failed to create job directory: {e}"));
    }

    // Create empty log files up front so immediate read_job_output works cleanly.
    let _ = File::create(job_dir.join("stdout.log"));
    let _ = File::create(job_dir.join("stderr.log"));

    let spec = json!({
        "job_id": job_id,
        "idempotency_key": idempotency_key,
        "command": command_str,
        "shell": shell.canonical(),
        "cwd": cwd_str,
        "timeout_ms": timeout_ms,
        "created_at_ms": created_at_ms
    });
    let initial_meta = json!({
        "job_id": job_id,
        "idempotency_key": idempotency_key,
        "status": "starting",
        "command": command_str,
        "shell": shell.canonical(),
        "cwd": cwd_str,
        "runner_pid": Value::Null,
        "child_pid": Value::Null,
        "created_at_ms": created_at_ms,
        "started_at_ms": Value::Null,
        "finished_at_ms": Value::Null,
        "duration_ms": 0,
        "timeout_ms": timeout_ms,
        "exit_code": Value::Null,
        "timed_out": false,
        "cancelled": false,
        "error": Value::Null,
        "stdout_bytes": 0,
        "stderr_bytes": 0,
        "stdout_truncated_on_disk": false,
        "stderr_truncated_on_disk": false
    });

    if let Err(e) = write_json_atomic(&job_dir.join("spec.json"), &spec)
        .and_then(|()| write_json_atomic(&job_dir.join("meta.json"), &initial_meta))
    {
        if let Some(ref m) = idem_marker_path {
            let _ = fs::remove_file(m);
        }
        return Err(e);
    }

    let exe = env::current_exe()
        .map_err(|e| format!("failed to resolve current plugin executable: {e}"))?;
    let mut runner_cmd = Command::new(&exe);
    runner_cmd
        .arg("--internal-job-runner")
        .arg(&job_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        runner_cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        clear_std_handle_inheritance();
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        runner_cmd.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
    }

    let runner = match runner_cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            if let Some(ref m) = idem_marker_path {
                let _ = fs::remove_file(m);
            }
            return Err(format!("failed to spawn detached job runner: {e}"));
        }
    };
    let runner_pid = runner.id();
    let _ = fs::write(job_dir.join("runner.pid"), format!("{runner_pid}\n"));
    drop(runner);

    Ok(json!({
        "job_id": job_id,
        "idempotency_key": idempotency_key,
        "status": "starting",
        "deduplicated": false,
        "shell": shell.canonical(),
        "cwd": cwd_str,
        "timeout_ms": timeout_ms,
        "runner_pid": runner_pid,
        "created_at_ms": created_at_ms
    }))
}

pub fn handle_job_status(
    cfg: &LocalConfig,
    args: &Value,
    job_root_override: Option<&Path>,
) -> Result<Value, String> {
    cfg.check_enabled()?;
    let job_id = args
        .get("job_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing required string 'job_id'".to_string())?;
    validate_job_id(job_id)?;
    let job_root = resolve_job_root(job_root_override)?;
    let job_dir = job_root.join(job_id);
    if !job_dir.join("meta.json").is_file() {
        return Err(format!("job '{job_id}' not found"));
    }
    load_and_reconcile_job(&job_dir)
}

fn read_stream_chunk(path: &Path, offset: u64, max_bytes: usize) -> Result<(Vec<u8>, u64, u64), String> {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((Vec::new(), 0, 0)),
        Err(e) => return Err(format!("failed to open '{}': {e}", path.display())),
    };
    let total_bytes = file.metadata().map(|m| m.len()).unwrap_or(0);
    let start = offset.min(total_bytes);
    if start >= total_bytes || max_bytes == 0 {
        return Ok((Vec::new(), start, total_bytes));
    }
    file.seek(SeekFrom::Start(start))
        .map_err(|e| format!("failed to seek '{}': {e}", path.display()))?;
    let to_read = (total_bytes - start).min(max_bytes as u64) as usize;
    let mut buf = vec![0u8; to_read];
    let mut read_total = 0usize;
    while read_total < to_read {
        match file.read(&mut buf[read_total..]) {
            Ok(0) => break,
            Ok(n) => read_total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("failed to read '{}': {e}", path.display())),
        }
    }
    buf.truncate(read_total);

    // If more bytes follow on disk and our slice ended mid-UTF-8 codepoint, back off
    // up to 3 bytes so consecutive cursor reads never split a multi-byte character.
    if start + (buf.len() as u64) < total_bytes {
        trim_trailing_incomplete_utf8(&mut buf);
    }
    Ok((buf, start, total_bytes))
}

fn trim_trailing_incomplete_utf8(buf: &mut Vec<u8>) {
    if buf.is_empty() {
        return;
    }
    // Inspect at most the last 3 bytes for an incomplete UTF-8 sequence.
    let check_from = buf.len().saturating_sub(3);
    for i in (check_from..buf.len()).rev() {
        let b = buf[i];
        if b < 0x80 {
            return;
        }
        if (b & 0xC0) != 0x80 {
            // Leading byte of a multi-byte sequence.
            let expected_len = if (b & 0xE0) == 0xC0 {
                2
            } else if (b & 0xF0) == 0xE0 {
                3
            } else if (b & 0xF8) == 0xF0 {
                4
            } else {
                return;
            };
            let avail = buf.len() - i;
            if avail < expected_len {
                buf.truncate(i);
            }
            return;
        }
    }
}

fn shrink_utf8_prefix_bytes(buf: &mut Vec<u8>, target_len: usize) {
    if buf.len() <= target_len {
        return;
    }
    buf.truncate(target_len);
    trim_trailing_incomplete_utf8(buf);
}

pub fn handle_read_job_output(
    cfg: &LocalConfig,
    args: &Value,
    job_root_override: Option<&Path>,
) -> Result<Value, String> {
    cfg.check_enabled()?;
    let job_id = args
        .get("job_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing required string 'job_id'".to_string())?;
    validate_job_id(job_id)?;

    let stream = args
        .get("stream")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "both".to_string());
    if !matches!(stream.as_str(), "both" | "stdout" | "stderr") {
        return Err(format!(
            "unsupported stream '{stream}' (expected 'both', 'stdout', or 'stderr')"
        ));
    }

    let max_bytes = args
        .get("max_bytes")
        .and_then(Value::as_u64)
        .map(|v| v as usize)
        .unwrap_or(DEFAULT_READ_BYTES);
    if !(MIN_MAX_OUTPUT_BYTES..=MAX_MAX_OUTPUT_BYTES).contains(&max_bytes) {
        return Err(format!(
            "max_bytes must be between {MIN_MAX_OUTPUT_BYTES} and {MAX_MAX_OUTPUT_BYTES}"
        ));
    }

    let offset_alias = args.get("offset").and_then(Value::as_u64);
    let req_stdout_offset = args
        .get("stdout_offset")
        .and_then(Value::as_u64)
        .or_else(|| if stream == "stdout" { offset_alias } else { None })
        .unwrap_or(0);
    let req_stderr_offset = args
        .get("stderr_offset")
        .and_then(Value::as_u64)
        .or_else(|| if stream == "stderr" { offset_alias } else { None })
        .unwrap_or(0);

    let job_root = resolve_job_root(job_root_override)?;
    let job_dir = job_root.join(job_id);
    if !job_dir.join("meta.json").is_file() {
        return Err(format!("job '{job_id}' not found"));
    }

    let meta = load_and_reconcile_job(&job_dir)?;
    let status = meta
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let done = is_terminal_status(status);

    let (mut out_bytes, out_start, out_total) = if stream == "stderr" {
        let total = file_size(&job_dir.join("stdout.log"));
        (Vec::new(), req_stdout_offset.min(total), total)
    } else {
        read_stream_chunk(&job_dir.join("stdout.log"), req_stdout_offset, max_bytes)?
    };

    let (mut err_bytes, err_start, err_total) = if stream == "stdout" {
        let total = file_size(&job_dir.join("stderr.log"));
        (Vec::new(), req_stderr_offset.min(total), total)
    } else {
        read_stream_chunk(&job_dir.join("stderr.log"), req_stderr_offset, max_bytes)?
    };

    let build_response = |ob: &[u8], eb: &[u8]| {
        let next_out = out_start.saturating_add(ob.len() as u64);
        let next_err = err_start.saturating_add(eb.len() as u64);
        let out_has_more = next_out < out_total;
        let err_has_more = next_err < err_total;
        let has_more = match stream.as_str() {
            "stdout" => out_has_more,
            "stderr" => err_has_more,
            _ => out_has_more || err_has_more,
        };
        json!({
            "job_id": job_id,
            "status": status,
            "exit_code": meta.get("exit_code").cloned().unwrap_or(Value::Null),
            "done": done,
            "stream": stream,
            "stdout": String::from_utf8_lossy(ob),
            "stdout_offset": out_start,
            "next_stdout_offset": next_out,
            "stdout_total_bytes": out_total,
            "stdout_has_more": out_has_more,
            "stderr": String::from_utf8_lossy(eb),
            "stderr_offset": err_start,
            "next_stderr_offset": next_err,
            "stderr_total_bytes": err_total,
            "stderr_has_more": err_has_more,
            "has_more": has_more,
            "eof": done && !has_more
        })
    };

    let mut resp = build_response(&out_bytes, &err_bytes);
    // Keep strictly below 64 KiB RPC frame cap even with heavy JSON escaping,
    // advancing next_*_offset only by the bytes actually returned so no data is lost.
    while serde_json::to_vec(&resp).map(|v| v.len()).unwrap_or(0) > MAX_SERIALIZED_RESULT_BYTES {
        if out_bytes.len() >= err_bytes.len() && out_bytes.len() > 256 {
            let new_len = (out_bytes.len() * 2) / 3;
            shrink_utf8_prefix_bytes(&mut out_bytes, new_len);
        } else if err_bytes.len() > 256 {
            let new_len = (err_bytes.len() * 2) / 3;
            shrink_utf8_prefix_bytes(&mut err_bytes, new_len);
        } else {
            break;
        }
        resp = build_response(&out_bytes, &err_bytes);
    }

    Ok(resp)
}

pub fn handle_cancel_job(
    cfg: &LocalConfig,
    args: &Value,
    job_root_override: Option<&Path>,
) -> Result<Value, String> {
    cancel_job_with_grace(cfg, args, job_root_override, CANCEL_WAIT_GRACE)
}

fn cancel_job_with_grace(
    cfg: &LocalConfig,
    args: &Value,
    job_root_override: Option<&Path>,
    wait_grace: Duration,
) -> Result<Value, String> {
    cfg.check_enabled()?;
    let job_id = args
        .get("job_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing required string 'job_id'".to_string())?;
    validate_job_id(job_id)?;

    let job_root = resolve_job_root(job_root_override)?;
    let job_dir = job_root.join(job_id);
    if !job_dir.join("meta.json").is_file() {
        return Err(format!("job '{job_id}' not found"));
    }

    let current = load_and_reconcile_job(&job_dir)?;
    let cur_status = current
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    if is_terminal_status(cur_status) {
        let cancel_req_exists = job_dir.join("cancel.req").exists();
        let mut resp = current;
        normalize_terminal_cancel_response(&mut resp, cancel_req_exists, false);
        return Ok(resp);
    }

    // Write durable cooperative cancel request ONLY; the caller never signals
    // cached raw PIDs/PGIDs (avoids PID/PGID reuse TOCTOU hazard).
    fs::write(job_dir.join("cancel.req"), format!("{}\n", now_epoch_ms()))
        .map_err(|e| format!("failed to write cancel request: {e}"))?;

    // Wait briefly for the runner (which owns the live child handle) to acknowledge
    // cancellation and persist a terminal status atomically.
    let deadline = Instant::now() + wait_grace;
    while Instant::now() < deadline {
        if let Ok(m) = load_and_reconcile_job(&job_dir) {
            if let Some(st) = m.get("status").and_then(Value::as_str) {
                if is_terminal_status(st) {
                    let cancel_req_exists = job_dir.join("cancel.req").exists();
                    let mut resp = m;
                    normalize_terminal_cancel_response(&mut resp, cancel_req_exists, true);
                    return Ok(resp);
                }
            }
        }
        thread::sleep(JOB_POLL_INTERVAL);
    }

    // Runner has not finalized within wait_grace: NEVER force-overwrite meta.json
    // to 'cancelled' or kill raw PIDs. Return truthful pending_unacknowledged state.
    let mut final_meta = load_and_reconcile_job(&job_dir)?;
    if let Some(st) = final_meta.get("status").and_then(Value::as_str) {
        if is_terminal_status(st) {
            let cancel_req_exists = job_dir.join("cancel.req").exists();
            normalize_terminal_cancel_response(&mut final_meta, cancel_req_exists, true);
            return Ok(final_meta);
        }
    }
    final_meta["cancel_requested"] = json!(true);
    final_meta["cancel_acknowledged"] = json!(false);
    final_meta["cancel_state"] = json!("pending_unacknowledged");
    final_meta["already_finished"] = json!(false);
    Ok(final_meta)
}

/// Normalizes cancellation response fields for terminal job records without
/// changing the existing `status` enum.
fn normalize_terminal_cancel_response(
    meta: &mut Value,
    cancel_req_exists: bool,
    newly_requested: bool,
) {
    let status = meta.get("status").and_then(Value::as_str).unwrap_or("");
    let is_cancelled = status == "cancelled";
    let is_unverified_or_lost = status == "lost"
        || meta.get("cancel_state").and_then(Value::as_str) == Some("termination_unverified")
        || meta.get("termination_verified").and_then(Value::as_bool) == Some(false);
    let prev_requested = meta
        .get("cancel_requested")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let acked = meta
        .get("cancel_acknowledged")
        .and_then(Value::as_bool)
        .unwrap_or(is_cancelled);
    meta["cancel_requested"] = json!(newly_requested || prev_requested || cancel_req_exists);
    meta["cancel_acknowledged"] = json!(acked);
    meta["already_finished"] = json!(!is_unverified_or_lost && (!newly_requested || !is_cancelled));
}

pub fn handle_list_jobs(
    cfg: &LocalConfig,
    args: &Value,
    job_root_override: Option<&Path>,
) -> Result<Value, String> {
    cfg.check_enabled()?;

    let filter = args
        .get("status")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    if let Some(ref f) = filter {
        if !matches!(
            f.as_str(),
            "starting"
                | "running"
                | "ok"
                | "failed"
                | "timed_out"
                | "cancelled"
                | "lost"
                | "active"
                | "finished"
        ) {
            return Err(format!("unsupported status filter '{f}'"));
        }
    }

    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .map(|v| (v as usize).clamp(1, MAX_LIST_LIMIT))
        .unwrap_or(DEFAULT_LIST_LIMIT);

    let job_root = resolve_job_root(job_root_override)?;
    let mut summaries: Vec<(u64, Value)> = Vec::new();

    if let Ok(entries) = fs::read_dir(&job_root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() || !path.join("meta.json").is_file() {
                continue;
            }
            let Ok(meta) = load_and_reconcile_job(&path) else {
                continue;
            };
            let status = meta
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            if let Some(ref f) = filter {
                let matches_filter = match f.as_str() {
                    "active" => !is_terminal_status(status),
                    "finished" => is_terminal_status(status),
                    exact => status == exact,
                };
                if !matches_filter {
                    continue;
                }
            }
            let created = meta
                .get("created_at_ms")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let cmd_preview = meta
                .get("command")
                .and_then(Value::as_str)
                .map(|c| {
                    if c.len() > 200 {
                        let end = c.floor_char_boundary(200);
                        format!("{}...", &c[..end])
                    } else {
                        c.to_string()
                    }
                })
                .unwrap_or_default();

            summaries.push((
                created,
                json!({
                    "job_id": meta.get("job_id").cloned().unwrap_or(Value::Null),
                    "idempotency_key": meta.get("idempotency_key").cloned().unwrap_or(Value::Null),
                    "status": status,
                    "exit_code": meta.get("exit_code").cloned().unwrap_or(Value::Null),
                    "command": cmd_preview,
                    "shell": meta.get("shell").cloned().unwrap_or(Value::Null),
                    "cwd": meta.get("cwd").cloned().unwrap_or(Value::Null),
                    "created_at_ms": created,
                    "duration_ms": meta.get("duration_ms").cloned().unwrap_or(json!(0)),
                    "stdout_log_bytes": meta.get("stdout_log_bytes").cloned().unwrap_or(json!(0)),
                    "stderr_log_bytes": meta.get("stderr_log_bytes").cloned().unwrap_or(json!(0))
                }),
            ));
        }
    }

    summaries.sort_by_key(|a| std::cmp::Reverse(a.0));
    let total = summaries.len();
    let jobs: Vec<Value> = summaries.into_iter().take(limit).map(|(_, v)| v).collect();

    Ok(json!({
        "jobs": jobs,
        "count": jobs.len(),
        "total_matching": total
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn make_temp_dir(tag: &str) -> TempDirGuard {
        let p = env::temp_dir().join(format!(
            "smh-term-jobs-{tag}-{}-{}",
            std::process::id(),
            now_epoch_ms()
        ));
        fs::create_dir_all(&p).unwrap();
        TempDirGuard(p)
    }

    fn enabled_cfg(root: &Path) -> LocalConfig {
        LocalConfig::from_raw(Some("1"), Some(root.to_string_lossy().as_ref()))
    }

    #[test]
    fn job_ops_fail_closed_when_disabled_locally() {
        let dir = make_temp_dir("disabled");
        let disabled = LocalConfig::from_raw(None, None);
        assert!(handle_start_job(&disabled, &json!({ "command": "echo hi" }), Some(&dir.0))
            .unwrap_err()
            .contains("disabled locally"));
        assert!(handle_job_status(&disabled, &json!({ "job_id": "job-1" }), Some(&dir.0))
            .unwrap_err()
            .contains("disabled locally"));
        assert!(handle_read_job_output(&disabled, &json!({ "job_id": "job-1" }), Some(&dir.0))
            .unwrap_err()
            .contains("disabled locally"));
        assert!(handle_cancel_job(&disabled, &json!({ "job_id": "job-1" }), Some(&dir.0))
            .unwrap_err()
            .contains("disabled locally"));
        assert!(handle_list_jobs(&disabled, &json!({}), Some(&dir.0))
            .unwrap_err()
            .contains("disabled locally"));
    }

    #[test]
    fn incremental_cursor_read_handles_utf8_boundaries_and_eof() {
        let dir = make_temp_dir("cursor");
        let cfg = enabled_cfg(&dir.0);
        let job_dir = dir.0.join("job-utf8-1");
        fs::create_dir_all(&job_dir).unwrap();
        write_json_atomic(
            &job_dir.join("meta.json"),
            &json!({
                "job_id": "job-utf8-1",
                "status": "ok",
                "exit_code": 0,
                "command": "echo",
                "shell": "powershell",
                "cwd": dir.0.to_string_lossy(),
                "created_at_ms": 1,
                "duration_ms": 10
            }),
        )
        .unwrap();
        // Repeat a multi-byte UTF-8 sequence so chunk splits hit mid-codepoint.
        let payload = "café-🚀-".repeat(60);
        fs::write(job_dir.join("stdout.log"), payload.as_bytes()).unwrap();
        fs::write(job_dir.join("stderr.log"), b"err-line\n").unwrap();

        let mut offset = 0u64;
        let mut reconstructed = String::new();
        let mut reads = 0;
        loop {
            let res = handle_read_job_output(
                &cfg,
                &json!({
                    "job_id": "job-utf8-1",
                    "stream": "stdout",
                    "stdout_offset": offset,
                    "max_bytes": 256
                }),
                Some(&dir.0),
            )
            .unwrap();
            let chunk = res["stdout"].as_str().unwrap();
            assert!(!chunk.contains('\u{FFFD}'), "split corrupted UTF-8: {chunk}");
            reconstructed.push_str(chunk);
            let next = res["next_stdout_offset"].as_u64().unwrap();
            assert!(next >= offset);
            offset = next;
            reads += 1;
            if res["eof"].as_bool().unwrap() {
                break;
            }
            assert!(reads < 20, "too many reads");
        }
        assert_eq!(reconstructed, payload);
        assert!(reads >= 2);
    }

    #[test]
    fn reconciles_stale_running_job_with_dead_pid_to_lost() {
        let dir = make_temp_dir("lost");
        let cfg = enabled_cfg(&dir.0);
        let job_dir = dir.0.join("job-dead-1");
        fs::create_dir_all(&job_dir).unwrap();
        // Spawn and wait on a trivial process to get a guaranteed-dead PID.
        #[cfg(windows)]
        let dead_pid = {
            let mut c = Command::new("cmd.exe").args(["/c", "exit 0"]).spawn().unwrap();
            let pid = c.id();
            let _ = c.wait();
            pid
        };
        #[cfg(not(windows))]
        let dead_pid = {
            let mut c = Command::new("/bin/sh").args(["-c", "exit 0"]).spawn().unwrap();
            let pid = c.id();
            let _ = c.wait();
            pid
        };

        write_json_atomic(
            &job_dir.join("meta.json"),
            &json!({
                "job_id": "job-dead-1",
                "status": "running",
                "runner_pid": dead_pid,
                "child_pid": dead_pid,
                "command": "cargo build",
                "shell": "powershell",
                "cwd": dir.0.to_string_lossy(),
                "created_at_ms": 1000,
                "started_at_ms": 1001
            }),
        )
        .unwrap();

        let st = handle_job_status(&cfg, &json!({ "job_id": "job-dead-1" }), Some(&dir.0)).unwrap();
        assert_eq!(st["status"], "lost");
        assert!(st["error"].as_str().unwrap().contains("no longer alive"));
    }

    #[test]
    fn runner_executes_streams_and_respects_cancel_flag() {
        let dir = make_temp_dir("runner-cancel");
        let cfg = enabled_cfg(&dir.0);
        let job_dir = dir.0.join("job-run-1");
        fs::create_dir_all(&job_dir).unwrap();
        let _ = File::create(job_dir.join("stdout.log"));
        let _ = File::create(job_dir.join("stderr.log"));

        #[cfg(windows)]
        let (shell, cmd) = ("powershell", "Write-Output 'line-one'; Start-Sleep -Seconds 10");
        #[cfg(not(windows))]
        let (shell, cmd) = ("sh", "echo line-one; sleep 10");

        write_json_atomic(
            &job_dir.join("spec.json"),
            &json!({
                "job_id": "job-run-1",
                "idempotency_key": Value::Null,
                "command": cmd,
                "shell": shell,
                "cwd": dir.0.to_string_lossy(),
                "timeout_ms": 15000,
                "created_at_ms": now_epoch_ms()
            }),
        )
        .unwrap();
        write_json_atomic(
            &job_dir.join("meta.json"),
            &json!({
                "job_id": "job-run-1",
                "status": "starting",
                "command": cmd,
                "shell": shell,
                "cwd": dir.0.to_string_lossy(),
                "created_at_ms": now_epoch_ms()
            }),
        )
        .unwrap();

        let job_dir_bg = job_dir.clone();
        let handle = thread::spawn(move || run_job_runner(&job_dir_bg));

        // Wait until runner marks running and writes 'line-one'.
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut saw_output = false;
        while Instant::now() < deadline {
            let out = handle_read_job_output(
                &cfg,
                &json!({ "job_id": "job-run-1", "stream": "stdout" }),
                Some(&dir.0),
            )
            .unwrap();
            if out["stdout"].as_str().unwrap().contains("line-one") {
                saw_output = true;
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert!(saw_output, "expected live incremental stdout while running");

        let cancelled =
            handle_cancel_job(&cfg, &json!({ "job_id": "job-run-1" }), Some(&dir.0)).unwrap();
        assert_eq!(cancelled["status"], "cancelled");
        assert_eq!(cancelled["cancelled"], true);
        handle.join().unwrap().unwrap();

        let listed = handle_list_jobs(
            &cfg,
            &json!({ "status": "cancelled" }),
            Some(&dir.0),
        )
        .unwrap();
        assert_eq!(listed["count"], 1);
        assert_eq!(listed["jobs"][0]["job_id"], "job-run-1");
    }

    #[test]
    fn rejects_invalid_job_id_and_path_traversal() {
        let dir = make_temp_dir("bad-id");
        let cfg = enabled_cfg(&dir.0);
        assert!(handle_job_status(&cfg, &json!({ "job_id": "../secret" }), Some(&dir.0)).is_err());
        assert!(handle_job_status(&cfg, &json!({ "job_id": "a/b" }), Some(&dir.0)).is_err());
        assert!(handle_job_status(&cfg, &json!({ "job_id": "" }), Some(&dir.0)).is_err());
    }

    #[test]
    fn write_json_atomic_replaces_existing_without_orphan_tmp() {
        let dir = make_temp_dir("atomic-replace");
        let target = dir.0.join("meta.json");
        let v1 = json!({ "job_id": "job-syn-1", "status": "starting", "seq": 1 });
        let v2 = json!({ "job_id": "job-syn-1", "status": "ok", "seq": 2 });

        write_json_atomic(&target, &v1).unwrap();
        assert_eq!(read_json_file(&target).unwrap(), v1);
        write_json_atomic(&target, &v2).unwrap();
        assert_eq!(read_json_file(&target).unwrap(), v2);

        let entries: Vec<String> = fs::read_dir(&dir.0)
            .unwrap()
            .filter_map(|e| e.ok().map(|x| x.file_name().to_string_lossy().to_string()))
            .collect();
        assert_eq!(entries, vec!["meta.json".to_string()]);
    }

    #[test]
    fn write_json_atomic_fails_closed_when_target_is_directory_and_cleans_tmp() {
        let dir = make_temp_dir("atomic-fail-closed");
        let target = dir.0.join("meta.json");
        fs::create_dir_all(&target).unwrap();
        let err = write_json_atomic(&target, &json!({ "job_id": "job-syn-2" })).unwrap_err();
        assert!(err.contains("previous contents preserved"), "unexpected error: {err}");
        assert!(target.is_dir());

        let leftovers: Vec<String> = fs::read_dir(&dir.0)
            .unwrap()
            .filter_map(|e| e.ok().map(|x| x.file_name().to_string_lossy().to_string()))
            .filter(|name| name.contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "orphan tmp files leaked: {leftovers:?}");
    }

    #[test]
    fn write_json_atomic_concurrent_readers_never_see_partial_json() {
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;

        let dir = make_temp_dir("atomic-concurrent");
        let target = dir.0.join("meta.json");
        write_json_atomic(
            &target,
            &json!({ "job_id": "job-syn-conc", "seq": 0, "pad": "x".repeat(256) }),
        )
        .unwrap();

        let done = Arc::new(AtomicBool::new(false));
        let done_reader = Arc::clone(&done);
        let target_reader = target.clone();
        let reader = thread::spawn(move || {
            let mut valid_reads = 0usize;
            while !done_reader.load(Ordering::Acquire) {
                match fs::read_to_string(&target_reader) {
                    Ok(raw) => {
                        let parsed: Value = serde_json::from_str(&raw)
                            .expect("concurrent reader observed partial or corrupt JSON");
                        assert_eq!(parsed["job_id"], "job-syn-conc");
                        assert!(parsed["seq"].as_u64().is_some());
                        valid_reads += 1;
                    }
                    Err(e) => {
                        // On Windows, transient sharing violations are possible during rename;
                        // partial/empty JSON is what must never occur.
                        let _ = e;
                    }
                }
            }
            valid_reads
        });

        for seq in 1..=100u64 {
            let val = json!({
                "job_id": "job-syn-conc",
                "seq": seq,
                "pad": "x".repeat((seq as usize % 8) * 64 + 128)
            });
            // On Windows, if the reader momentarily holds a share handle, fail-closed Err is
            // permitted and must leave the previous valid file intact.
            let _ = write_json_atomic(&target, &val);
        }
        done.store(true, Ordering::Release);
        let _valid_reads = reader.join().unwrap();

        // Final file must still be valid JSON with intact schema.
        let final_val = read_json_file(&target).unwrap();
        assert_eq!(final_val["job_id"], "job-syn-conc");
        assert!(final_val["seq"].as_u64().is_some());
    }

    #[test]
    fn write_json_atomic_collision_never_deletes_preexisting_unowned_tmp() {
        let dir = make_temp_dir("atomic-collision");
        let target = dir.0.join("meta.json");
        let original = json!({ "job_id": "job-orig", "status": "running" });
        write_json_atomic(&target, &original).unwrap();

        let pre_existing_tmp = dir.0.join("meta.tmp.collision");
        let sentinel = b"UNOWNED_TEMP_CONTENT_DO_NOT_DELETE";
        fs::write(&pre_existing_tmp, sentinel).unwrap();

        let bytes = serde_json::to_vec_pretty(&json!({ "job_id": "job-new", "status": "ok" }))
            .unwrap();
        let (already_exists, err) =
            commit_bytes_with_tmp(&target, &bytes, pre_existing_tmp.clone()).unwrap_err();
        assert!(already_exists, "expected already_exists=true on collision");
        assert!(err.contains("failed to create temp file"), "unexpected err: {err}");
        // Pre-existing unowned temp file MUST survive untouched.
        assert_eq!(fs::read(&pre_existing_tmp).unwrap(), sentinel);
        // Previous committed target MUST survive untouched.
        assert_eq!(read_json_file(&target).unwrap(), original);
    }

    #[test]
    fn write_json_atomic_preserves_target_on_windows_exclusive_lock() {
        let dir = make_temp_dir("atomic-locked");
        let target = dir.0.join("meta.json");
        let original = json!({ "job_id": "job-locked", "status": "starting" });
        write_json_atomic(&target, &original).unwrap();

        // Use an explicit Windows sharing mode that denies FILE_SHARE_DELETE.
        // Rust's default File::open shares deletion, so it is not a lock fixture.
        #[cfg(windows)]
        let _reader_hold = {
            use std::os::windows::fs::OpenOptionsExt;
            fs::OpenOptions::new().read(true).share_mode(0x00000001 | 0x00000002).open(&target).unwrap()
        };
        #[cfg(not(windows))]
        let _reader_hold = File::open(&target).unwrap();
        let res = write_json_atomic(&target, &json!({ "job_id": "job-locked", "status": "ok" }));
        #[cfg(windows)]
        {
            let err = res.expect_err("expected fail-closed Err while destination is locked");
            assert!(err.contains("previous contents preserved"));
            drop(_reader_hold);
            assert_eq!(read_json_file(&target).unwrap(), original);
        }
        #[cfg(not(windows))]
        {
            // POSIX rename(2) atomically replaces the directory entry while old fd stays valid.
            res.unwrap();
            drop(_reader_hold);
            assert_eq!(read_json_file(&target).unwrap()["status"], "ok");
        }

        let leftovers: Vec<String> = fs::read_dir(&dir.0)
            .unwrap()
            .filter_map(|e| e.ok().map(|x| x.file_name().to_string_lossy().to_string()))
            .filter(|name| name.contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "orphan tmp files leaked: {leftovers:?}");
    }

    #[test]
    fn write_json_atomic_survives_stale_temp_file_with_different_name() {
        let dir = make_temp_dir("atomic-stale-tmp");
        let target = dir.0.join("meta.json");
        let stale = target.with_extension(format!("tmp.{}.0.0", std::process::id()));
        fs::write(&stale, b"STALE_PID_REUSE_FILE").unwrap();

        let payload = json!({ "job_id": "job-stale", "status": "ok" });
        write_json_atomic(&target, &payload).unwrap();
        assert_eq!(read_json_file(&target).unwrap(), payload);
        // Stale unowned file must NOT have been deleted.
        assert_eq!(fs::read(&stale).unwrap(), b"STALE_PID_REUSE_FILE");
    }

    #[test]
    fn cancel_unacknowledged_never_forces_cancelled_or_kills_raw_pid() {
        let dir = make_temp_dir("cancel-unacked");
        let job_id = "job-unacked-1";
        let job_dir = dir.0.join(job_id);
        fs::create_dir_all(&job_dir).unwrap();
        // Use current test process PID as a guaranteed-alive mock runner PID:
        // proves handle_cancel_job never attempts to kill the raw runner PID.
        let meta = json!({
            "job_id": job_id,
            "status": "running",
            "runner_pid": std::process::id(),
            "child_pid": u32::MAX,
            "created_at_ms": now_epoch_ms(),
            "started_at_ms": now_epoch_ms()
        });
        write_json_atomic(&job_dir.join("meta.json"), &meta).unwrap();
        let cfg = enabled_cfg(&dir.0);
        let resp = cancel_job_with_grace(
            &cfg,
            &json!({ "job_id": job_id }),
            Some(&dir.0),
            Duration::from_millis(40),
        )
        .unwrap();
        assert_eq!(resp["status"], "running");
        assert_eq!(resp["cancel_requested"], true);
        assert_eq!(resp["cancel_acknowledged"], false);
        assert_eq!(resp["cancel_state"], "pending_unacknowledged");
        assert_eq!(resp["already_finished"], false);
        assert!(job_dir.join("cancel.req").is_file());
        // On-disk meta.json must NOT have been overwritten to cancelled.
        let disk = read_json_file(&job_dir.join("meta.json")).unwrap();
        assert_eq!(disk["status"], "running");
    }

    #[cfg(unix)]
    #[test]
    fn unix_liveness_rejects_invalid_pid_and_detects_current_process() {
        assert!(!is_pid_alive(0));
        assert!(!is_pid_alive(u32::MAX));
        assert!(!is_pid_alive(i32::MAX as u32 + 1));
        assert!(is_pid_alive(std::process::id()));
    }

    #[test]
    fn dead_runner_with_cancel_req_reconciles_to_lost_unacknowledged() {
        let dir = make_temp_dir("cancel-lost-runner");
        let job_dir = dir.0.join("job-lost-1");
        fs::create_dir_all(&job_dir).unwrap();
        let meta = json!({
            "job_id": "job-lost-1",
            "status": "running",
            "runner_pid": u32::MAX,
            "created_at_ms": 1,
            "started_at_ms": 1
        });
        write_json_atomic(&job_dir.join("meta.json"), &meta).unwrap();
        fs::write(job_dir.join("cancel.req"), b"2\n").unwrap();

        let reconciled = load_and_reconcile_job(&job_dir).unwrap();
        assert_eq!(reconciled["status"], "lost");
        assert_eq!(reconciled["cancelled"], false);
        assert_eq!(reconciled["cancel_requested"], true);
        assert_eq!(reconciled["cancel_acknowledged"], false);
        assert_eq!(reconciled["cancel_state"], "unacknowledged_runner_lost");
    }

    #[test]
    fn legacy_terminal_meta_without_cancel_fields_stays_compatible() {
        let dir = make_temp_dir("cancel-legacy-meta");
        let job_dir = dir.0.join("job-legacy-ok");
        fs::create_dir_all(&job_dir).unwrap();
        let meta = json!({
            "job_id": "job-legacy-ok",
            "status": "ok",
            "exit_code": 0,
            "created_at_ms": 1,
            "finished_at_ms": 2
        });
        write_json_atomic(&job_dir.join("meta.json"), &meta).unwrap();

        let loaded = load_and_reconcile_job(&job_dir).unwrap();
        assert_eq!(loaded["status"], "ok");
        assert_eq!(loaded["exit_code"], 0);
        let cfg = enabled_cfg(&dir.0);
        let cancel_resp = handle_cancel_job(&cfg, &json!({ "job_id": "job-legacy-ok" }), Some(&dir.0)).unwrap();
        assert_eq!(cancel_resp["status"], "ok");
        assert_eq!(cancel_resp["already_finished"], true);
        assert_eq!(cancel_resp["cancel_requested"], false);
    }

    #[test]
    fn classify_runner_outcome_is_truthful_for_unverified_and_natural_exit() {
        // Verified termination acknowledges cancelled.
        let acked = classify_runner_outcome(true, true, false, None, None, Some(true));
        assert_eq!(acked.status, "cancelled");
        assert!(acked.cancelled);
        assert!(acked.cancel_requested);
        assert!(acked.cancel_acknowledged);
        assert_eq!(acked.cancel_state, "acknowledged");

        // Failed/unverified termination MUST NOT falsely acknowledge cancelled.
        let unverified = classify_runner_outcome(true, true, false, None, None, Some(false));
        assert_eq!(unverified.status, "failed");
        assert!(!unverified.cancelled);
        assert!(unverified.cancel_requested);
        assert!(!unverified.cancel_acknowledged);
        assert_eq!(unverified.cancel_state, "termination_unverified");

        // Natural exit before cancel preserves exit status and does not acknowledge cancel.
        let natural_ok = classify_runner_outcome(false, true, false, None, Some(0), None);
        assert_eq!(natural_ok.status, "ok");
        assert!(!natural_ok.cancelled);
        assert!(natural_ok.cancel_requested);
        assert!(!natural_ok.cancel_acknowledged);
        assert_eq!(natural_ok.cancel_state, "exited_before_cancel");

        let natural_fail = classify_runner_outcome(false, true, false, None, Some(7), None);
        assert_eq!(natural_fail.status, "failed");
        assert!(!natural_fail.cancelled);
        assert!(natural_fail.cancel_requested);
        assert!(!natural_fail.cancel_acknowledged);
        assert_eq!(natural_fail.cancel_state, "exited_before_cancel");
    }

    #[test]
    fn terminate_child_tree_on_already_exited_owned_child_skips_signal() {
        let mut cmd = if cfg!(windows) {
            let mut c = Command::new("cmd.exe");
            c.args(["/d", "/s", "/c", "exit 0"]);
            c
        } else {
            let mut c = Command::new("/bin/sh");
            c.args(["-c", "exit 0"]);
            c
        };
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = spawn_owned_child(cmd, true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            // Wait until the OS finishes exiting the child without reaping it via wait().
            thread::sleep(Duration::from_millis(50));
            if let Ok(Some(status)) = owned_child_try_wait(&mut child) {
                assert_eq!(status.code(), Some(0));
                break;
            }
        }
        let outcome = terminate_child_tree(&mut child);
        assert!(outcome.verified_terminated);
        assert!(!outcome.signal_attempted);
        assert!(!outcome.escaped_descendants_possible);
        assert_eq!(outcome.exit_status.and_then(|s| s.code()), Some(0));
    }

    #[test]
    fn terminate_child_tree_terminates_live_owned_child_truthfully() {
        let mut cmd = if cfg!(windows) {
            let mut c = Command::new("powershell.exe");
            c.args(["-NoProfile", "-NonInteractive", "-Command", "Start-Sleep -Seconds 30"]);
            c
        } else {
            let mut c = Command::new("/bin/sh");
            c.args(["-c", "sleep 30"]);
            c
        };
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = spawn_owned_child(cmd, true).unwrap();
        let outcome = terminate_child_tree(&mut child);
        assert!(outcome.verified_terminated, "outcome={outcome:?}");
        assert!(outcome.signal_attempted, "outcome={outcome:?}");
        #[cfg(windows)]
        assert!(
            !outcome.escaped_descendants_possible,
            "Windows JobObject should verify empty job: {outcome:?}"
        );
        #[cfg(unix)]
        assert!(
            outcome.escaped_descendants_possible,
            "Unix PGID must report residual setsid escape possibility: {outcome:?}"
        );
    }

    #[test]
    fn repeat_cancel_preserves_historical_requested_and_legacy_ack() {
        let mut confirmed = json!({
            "status": "cancelled",
            "cancelled": true,
            "cancel_requested": true,
            "cancel_acknowledged": true,
            "cancel_state": "acknowledged"
        });
        normalize_terminal_cancel_response(&mut confirmed, true, false);
        assert_eq!(confirmed["cancel_requested"], true);
        assert_eq!(confirmed["cancel_acknowledged"], true);
        assert_eq!(confirmed["already_finished"], true);

        let mut legacy_cancelled = json!({
            "status": "cancelled",
            "cancelled": true
        });
        normalize_terminal_cancel_response(&mut legacy_cancelled, true, false);
        assert_eq!(legacy_cancelled["cancel_requested"], true);
        assert_eq!(legacy_cancelled["cancel_acknowledged"], true);
        assert_eq!(legacy_cancelled["already_finished"], true);

        let mut legacy_ok = json!({
            "status": "ok",
            "exit_code": 0
        });
        normalize_terminal_cancel_response(&mut legacy_ok, false, false);
        assert_eq!(legacy_ok["cancel_requested"], false);
        assert_eq!(legacy_ok["cancel_acknowledged"], false);
        assert_eq!(legacy_ok["already_finished"], true);
    }

    #[test]
    fn lost_and_unverified_termination_never_report_already_finished() {
        let mut lost = json!({
            "status": "lost",
            "cancelled": false,
            "cancel_requested": true,
            "cancel_acknowledged": false,
            "cancel_state": "unacknowledged_runner_lost"
        });
        normalize_terminal_cancel_response(&mut lost, true, false);
        assert_eq!(lost["cancel_requested"], true);
        assert_eq!(lost["cancel_acknowledged"], false);
        assert_eq!(lost["already_finished"], false);

        let mut lost_race = json!({
            "status": "lost",
            "cancelled": false,
            "cancel_requested": true,
            "cancel_acknowledged": false,
            "cancel_state": "unacknowledged_runner_lost"
        });
        normalize_terminal_cancel_response(&mut lost_race, true, true);
        assert_eq!(lost_race["cancel_requested"], true);
        assert_eq!(lost_race["cancel_acknowledged"], false);
        assert_eq!(lost_race["already_finished"], false);

        let mut unverified = json!({
            "status": "failed",
            "cancelled": false,
            "cancel_requested": true,
            "cancel_acknowledged": false,
            "cancel_state": "termination_unverified",
            "termination_verified": false
        });
        normalize_terminal_cancel_response(&mut unverified, true, false);
        assert_eq!(unverified["cancel_requested"], true);
        assert_eq!(unverified["cancel_acknowledged"], false);
        assert_eq!(unverified["already_finished"], false);

        let mut natural_ok = json!({
            "status": "ok",
            "exit_code": 0,
            "cancelled": false,
            "cancel_requested": true,
            "cancel_acknowledged": false,
            "cancel_state": "exited_before_cancel"
        });
        normalize_terminal_cancel_response(&mut natural_ok, true, true);
        assert_eq!(natural_ok["cancel_requested"], true);
        assert_eq!(natural_ok["cancel_acknowledged"], false);
        assert_eq!(natural_ok["already_finished"], true);
    }

    #[test]
    fn resolve_job_log_capture_marks_timeout_incomplete_and_preserves_size() {
        let dir = make_temp_dir("job-log-capture-timeout");
        let log_path = dir.0.join("stdout.log");
        fs::write(&log_path, b"partial-output").unwrap();

        let (tx_ok, rx_ok) = mpsc::channel();
        tx_ok.send((14, false)).unwrap();
        assert_eq!(
            resolve_job_log_capture(Some(rx_ok), &log_path, Duration::from_millis(50)),
            (14, false, false)
        );

        let (_tx_hold, rx_timeout) = mpsc::channel::<(u64, bool)>();
        assert_eq!(
            resolve_job_log_capture(Some(rx_timeout), &log_path, Duration::from_millis(10)),
            (14, true, true)
        );

        let (tx_drop, rx_drop) = mpsc::channel::<(u64, bool)>();
        drop(tx_drop);
        assert_eq!(
            resolve_job_log_capture(Some(rx_drop), &log_path, Duration::from_millis(10)),
            (14, true, true)
        );
    }
}
