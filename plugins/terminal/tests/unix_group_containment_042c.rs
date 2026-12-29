#![cfg(unix)]
//! Standalone Unix owned-process-group containment regression fixture (REUSE-042C).
//!
//! Copy into `plugins/terminal/tests/unix_group_containment_042c.rs` and run on Linux:
//!   cargo test -p smh-plugin-terminal --test unix_group_containment_042c --locked --offline -- --nocapture
//!
//! Safety properties:
//! - Exercises the actual `smh-plugin-terminal` binary via its existing stdio JSON API
//!   (`{ "op": ..., "args": ... }` -> `{ "ok": ..., "result": ..., "error": ... }`).
//! - Uses zero raw PID kills, zero arbitrary process inspection (`/proc`, `ps`, `pgrep`),
//!   and zero external crates beyond `std` and `serde_json` (already used by `jobs_e2e.rs`).
//! - Every disposable shell child is strictly self-bounded (max ~6s for same-PGID children,
//!   max ~2.5s for the `setsid` residual probe) so no process can run indefinitely even if
//!   a test assertion panics or containment fails.
//! - Uses `TempDirGuard` (RAII `Drop`) so temporary directories are always cleaned up.

use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const HEARTBEAT_POLL_INTERVAL: Duration = Duration::from_millis(50);
const HEARTBEAT_QUIESCE_SETTLE: Duration = Duration::from_millis(100);
const HEARTBEAT_IMMOBILITY_GRACE: Duration = Duration::from_millis(600);
const HEARTBEAT_START_TIMEOUT: Duration = Duration::from_secs(3);
const SETSID_MAX_WAIT: Duration = Duration::from_secs(5);

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(tag: &str) -> TempDirGuard {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!("smh-term-042c-{tag}-{}-{ts}", std::process::id()));
    fs::create_dir_all(&p).unwrap();
    TempDirGuard(p)
}

fn sh_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn call_plugin(work_root: &Path, job_dir: &Path, op: &str, args: Value) -> Value {
    let bin = env!("CARGO_BIN_EXE_smh-plugin-terminal");
    let mut child = Command::new(bin)
        .env("SMH_TERMINAL_ENABLE", "1")
        .env("SMH_TERMINAL_ROOT", work_root)
        .env("SMH_TERMINAL_JOB_DIR", job_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn terminal plugin");

    let req = format!("{}\n", json!({ "op": op, "args": args }));
    child
        .stdin
        .take()
        .unwrap()
        .write_all(req.as_bytes())
        .expect("write req");

    let out = child.wait_with_output().expect("wait plugin");
    assert!(
        out.status.success(),
        "plugin exited non-zero: {:?}",
        out.status
    );
    let line = String::from_utf8(out.stdout).expect("utf8 stdout");
    serde_json::from_str(line.trim()).expect("valid JSON response")
}

fn file_byte_len(path: &Path) -> u64 {
    fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

fn wait_for_heartbeat_growth(path: &Path, min_bytes: u64, timeout: Duration) -> u64 {
    let deadline = Instant::now() + timeout;
    loop {
        let len = file_byte_len(path);
        if len >= min_bytes {
            return len;
        }
        assert!(
            Instant::now() < deadline,
            "heartbeat file {} did not reach {min_bytes} bytes within {timeout:?} (got {len})",
            path.display()
        );
        thread::sleep(HEARTBEAT_POLL_INTERVAL);
    }
}

fn assert_heartbeat_stopped(path: &Path, settle: Duration, grace: Duration, context: &str) {
    thread::sleep(settle);
    let before = file_byte_len(path);
    thread::sleep(grace);
    let after = file_byte_len(path);
    assert_eq!(
        after, before,
        "{context}: heartbeat file {} continued growing after termination (before={before}, after={after})",
        path.display()
    );
}

#[test]
fn run_command_timeout_kills_term_ignoring_same_pgid_child() {
    let work = temp_dir("timeout-work");
    let jobs = temp_dir("timeout-jobs");
    let hb_path = work.0.join("hb_timeout.log");
    let hb_q = sh_single_quote(&hb_path.to_string_lossy());

    // Spawn a disposable same-process-group background child that ignores SIGTERM.
    // The loop is strictly capped at 60 * 0.1s = 6s so it self-exits even on failure.
    let cmd = format!(
        "(trap '' TERM; i=0; while [ \"$i\" -lt 60 ]; do printf 'tick\\n' >> {hb_q}; sleep 0.1; i=$((i+1)); done) & \
         printf 'leader-ready\\n'; \
         wait"
    );

    let res = call_plugin(
        &work.0,
        &jobs.0,
        "run_command",
        json!({
            "command": cmd,
            "shell": "sh",
            "timeout_ms": 800
        }),
    );

    assert_eq!(res["ok"], true, "run_command returned error: {res}");
    let r = &res["result"];
    assert_eq!(r["status"], "timed_out", "expected timed_out: {r}");
    assert_eq!(r["timed_out"], true, "expected timed_out=true: {r}");
    assert_eq!(
        r["termination_verified"], true,
        "expected termination_verified=true on same-PGID kill: {r}"
    );
    assert_eq!(
        r["escaped_descendants_possible"], true,
        "Unix killpg must truthfully report escaped_descendants_possible=true: {r}"
    );
    assert_ne!(
        r["capture_incomplete"], true,
        "stdout/stderr pipes should close cleanly after same-PGID SIGKILL: {r}"
    );

    let stdout = r["stdout"].as_str().unwrap_or("");
    assert!(
        stdout.contains("leader-ready"),
        "expected leader-ready marker in stdout: {stdout:?}"
    );

    let recorded = file_byte_len(&hb_path);
    assert!(
        recorded >= 5,
        "expected at least one 'tick\\n' heartbeat before timeout (got {recorded} bytes)"
    );

    assert_heartbeat_stopped(
        &hb_path,
        HEARTBEAT_QUIESCE_SETTLE,
        HEARTBEAT_IMMOBILITY_GRACE,
        "run_command timeout",
    );
}

#[test]
fn detached_cancel_kills_term_ignoring_same_pgid_child() {
    let work = temp_dir("cancel-work");
    let jobs = temp_dir("cancel-jobs");
    let hb_path = work.0.join("hb_cancel.log");
    let hb_q = sh_single_quote(&hb_path.to_string_lossy());

    // Same-PGID child ignores SIGTERM and emits bounded heartbeat ticks (max 6s lifetime).
    let cmd = format!(
        "(trap '' TERM; i=0; while [ \"$i\" -lt 60 ]; do printf 'tick\\n' >> {hb_q}; sleep 0.1; i=$((i+1)); done) & \
         printf 'leader-ready\\n'; \
         wait"
    );

    let started = call_plugin(
        &work.0,
        &jobs.0,
        "start_job",
        json!({ "command": cmd }),
    );
    assert_eq!(started["ok"], true, "start_job failed: {started}");
    let job_id = started["result"]["job_id"]
        .as_str()
        .expect("job_id string")
        .to_string();

    // Wait until runner reports running AND the TERM-ignoring child has started ticking.
    let run_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(
            Instant::now() < run_deadline,
            "detached job {job_id} never entered running state"
        );
        let st = call_plugin(&work.0, &jobs.0, "job_status", json!({ "job_id": job_id }));
        assert_eq!(st["ok"], true, "job_status failed: {st}");
        if st["result"]["status"] == "running" {
            break;
        }
        thread::sleep(HEARTBEAT_POLL_INTERVAL);
    }
    let pre_cancel_bytes = wait_for_heartbeat_growth(&hb_path, 5, HEARTBEAT_START_TIMEOUT);
    assert!(pre_cancel_bytes >= 5);

    let cancel_t0 = Instant::now();
    let cancelled = call_plugin(&work.0, &jobs.0, "cancel_job", json!({ "job_id": job_id }));
    assert_eq!(cancelled["ok"], true, "cancel_job failed: {cancelled}");
    assert_eq!(cancelled["result"]["status"], "cancelled", "got: {cancelled}");
    assert_eq!(cancelled["result"]["cancelled"], true, "got: {cancelled}");
    assert_eq!(
        cancelled["result"]["cancel_requested"], true,
        "got: {cancelled}"
    );
    assert!(
        cancel_t0.elapsed() < Duration::from_secs(5),
        "cancel_job took too long: {:?}",
        cancel_t0.elapsed()
    );

    // Confirm final job metadata truthfully reports Unix residual risk.
    let final_st = call_plugin(&work.0, &jobs.0, "job_status", json!({ "job_id": job_id }));
    assert_eq!(final_st["ok"], true, "final job_status failed: {final_st}");
    assert_eq!(
        final_st["result"]["escaped_descendants_possible"], true,
        "detached cancel must truthfully report escaped_descendants_possible=true: {final_st}"
    );

    assert_heartbeat_stopped(
        &hb_path,
        HEARTBEAT_QUIESCE_SETTLE,
        HEARTBEAT_IMMOBILITY_GRACE,
        "detached cancel_job",
    );

    // Second cancel is idempotent.
    let cancelled_again = call_plugin(&work.0, &jobs.0, "cancel_job", json!({ "job_id": job_id }));
    assert_eq!(cancelled_again["ok"], true);
    assert_eq!(cancelled_again["result"]["already_finished"], true);
}

#[test]
fn setsid_escaped_child_is_distinguished_and_self_exits_bounded() {
    let work = temp_dir("setsid-work");
    let jobs = temp_dir("setsid-jobs");
    let hb_path = work.0.join("hb_setsid.log");
    let hb_q = sh_single_quote(&hb_path.to_string_lossy());

    // Probe for `setsid` without arbitrary process inspection.
    let probe = call_plugin(
        &work.0,
        &jobs.0,
        "run_command",
        json!({
            "command": "command -v setsid >/dev/null 2>&1 && printf 'yes\\n' || printf 'no\\n'",
            "shell": "sh",
            "timeout_ms": 2000
        }),
    );
    assert_eq!(probe["ok"], true, "setsid probe failed: {probe}");
    if probe["result"]["stdout"]
        .as_str()
        .unwrap_or("")
        .trim()
        != "yes"
    {
        eprintln!("SKIP: setsid command not available in PATH");
        return;
    }

    // Launch a strictly bounded child in a NEW session via `setsid` (max 25 * 0.1s = 2.5s).
    // Redirect stdio to /dev/null so the escaped child does not hold the plugin's pipes open.
    let inner = format!(
        "trap '' TERM; i=0; while [ \"$i\" -lt 25 ]; do printf 'esc\\n' >> {hb_q}; sleep 0.1; i=$((i+1)); done"
    );
    let cmd = format!(
        "setsid sh -c {} </dev/null >/dev/null 2>&1 & \
         printf 'leader-ready\\n'; \
         sleep 10",
        sh_single_quote(&inner)
    );

    let res = call_plugin(
        &work.0,
        &jobs.0,
        "run_command",
        json!({
            "command": cmd,
            "shell": "sh",
            "timeout_ms": 800
        }),
    );
    assert_eq!(res["ok"], true, "run_command failed: {res}");
    let r = &res["result"];
    assert_eq!(r["status"], "timed_out", "expected timed_out: {r}");
    assert_eq!(r["timed_out"], true, "expected timed_out=true: {r}");
    assert_eq!(
        r["escaped_descendants_possible"], true,
        "setsid residual must be disclosed via escaped_descendants_possible=true: {r}"
    );

    let after_timeout = file_byte_len(&hb_path);
    assert!(
        after_timeout >= 4,
        "expected escaped child to write at least one 'esc\\n' tick (got {after_timeout} bytes)"
    );

    // Unlike same-PGID children, a setsid child may continue ticking after leader kill.
    // Wait boundedly until it stops (self-exits at ~2.5s) and verify zero lingering activity.
    let deadline = Instant::now() + SETSID_MAX_WAIT;
    let mut observed_post_timeout_growth = false;
    let mut last_len = after_timeout;
    loop {
        thread::sleep(Duration::from_millis(250));
        let cur = file_byte_len(&hb_path);
        if cur > last_len {
            observed_post_timeout_growth = true;
            last_len = cur;
        } else {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "bounded setsid child did not self-exit within {SETSID_MAX_WAIT:?} (len={cur})"
        );
    }
    eprintln!(
        "setsid residual probe: after_timeout={after_timeout}B, final={last_len}B, post_timeout_growth={observed_post_timeout_growth}"
    );
    assert_heartbeat_stopped(
        &hb_path,
        HEARTBEAT_QUIESCE_SETTLE,
        HEARTBEAT_IMMOBILITY_GRACE,
        "setsid residual self-exit",
    );
}
