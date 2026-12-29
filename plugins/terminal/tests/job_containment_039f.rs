//! Isolated REUSE-039F verification tests for Windows JobObject child+grandchild
//! containment, bounded sync timeout, and detached cancellation via owned handle
//! and pipe EOF / heartbeat evidence (no raw PID query or kill).

#![cfg(windows)]

use serde_json::{json, Value};
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = env::temp_dir().join(format!(
            "smh-039f-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn call_plugin(job_dir: &Path, root: &Path, op: &str, args: Value) -> Value {
    let bin = env!("CARGO_BIN_EXE_smh-plugin-terminal");
    let mut child = Command::new(bin)
        .env("SMH_TERMINAL_ENABLE", "1")
        .env("SMH_TERMINAL_ROOT", root)
        .env("SMH_TERMINAL_JOB_DIR", job_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn smh-plugin-terminal");

    let req = json!({ "op": op, "args": args });
    writeln!(child.stdin.as_mut().unwrap(), "{req}").unwrap();
    drop(child.stdin.take());

    let mut line = String::new();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    reader.read_line(&mut line).unwrap();
    let status = child.wait().unwrap();
    assert!(status.success(), "plugin exited non-zero: {status}");
    let resp: Value = serde_json::from_str(line.trim())
        .unwrap_or_else(|e| panic!("invalid plugin JSON '{line}': {e}"));
    assert_eq!(resp["ok"], true, "plugin op '{op}' failed: {resp}");
    resp["result"].clone()
}

fn file_len(path: &Path) -> u64 {
    fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

#[test]
fn windows_sync_timeout_terminates_child_and_grandchild_with_pipe_eof() {
    let tmp = TempDir::new("sync-tree");
    let job_dir = tmp.0.join("jobs");
    let hb = tmp.0.join("heartbeat.txt");
    let script = tmp.0.join("grandchild.cmd");
    // Grandchild inherits parent stdout/stderr pipes, prints GRANDCHILD_READY,
    // and appends heartbeat ticks for ~30s unless terminated by the JobObject.
    fs::write(
        &script,
        format!(
            "@echo off\r\necho GRANDCHILD_READY\r\nfor /L %%i in (1,1,200) do (\r\n  echo tick-%%i>>\"{}\"\r\n  ping -n 1 -w 150 127.0.0.1 >nul\r\n)\r\n",
            hb.display()
        ),
    )
    .unwrap();

    let cmd = "echo PARENT_READY & cmd.exe /d /c grandchild.cmd".to_string();
    let started = Instant::now();
    let res = call_plugin(
        &job_dir,
        &tmp.0,
        "run_command",
        json!({
            "shell": "cmd",
            "command": cmd,
            "timeout_ms": 1200
        }),
    );
    let elapsed = started.elapsed();

    assert!(elapsed < Duration::from_secs(6), "timeout took too long: {elapsed:?}");
    assert_eq!(res["status"], "timed_out", "res={res}");
    assert_eq!(res["timed_out"], true, "res={res}");
    assert!(res["exit_code"].is_null(), "res={res}");
    assert_eq!(res["termination_verified"], true, "res={res}");
    assert_eq!(res["escaped_descendants_possible"], false, "res={res}");

    let stdout = res["stdout"].as_str().unwrap_or("");
    assert!(stdout.contains("PARENT_READY"), "stdout={stdout:?}");
    assert!(stdout.contains("GRANDCHILD_READY"), "stdout={stdout:?}");

    let len_after_timeout = file_len(&hb);
    assert!(len_after_timeout > 0, "expected grandchild heartbeat file to have ticks");
    std::thread::sleep(Duration::from_millis(600));
    let len_later = file_len(&hb);
    assert_eq!(
        len_after_timeout, len_later,
        "grandchild kept writing heartbeat after JobObject timeout! before={len_after_timeout} after={len_later}"
    );
}

#[test]
fn windows_detached_cancel_terminates_child_and_grandchild_truthfully() {
    let tmp = TempDir::new("detached-tree");
    let job_dir = tmp.0.join("jobs");
    let hb = tmp.0.join("heartbeat.txt");
    let script = tmp.0.join("grandchild.cmd");
    fs::write(
        &script,
        format!(
            "@echo off\r\necho GRANDCHILD_READY\r\nfor /L %%i in (1,1,200) do (\r\n  echo tick-%%i>>\"{}\"\r\n  ping -n 1 -w 150 127.0.0.1 >nul\r\n)\r\n",
            hb.display()
        ),
    )
    .unwrap();

    let cmd = "echo PARENT_READY & cmd.exe /d /c grandchild.cmd".to_string();
    let started = call_plugin(
        &job_dir,
        &tmp.0,
        "start_job",
        json!({
            "shell": "cmd",
            "command": cmd,
            "timeout_ms": 30000
        }),
    );
    let job_id = started["job_id"].as_str().unwrap().to_string();

    // Poll until grandchild is confirmed running via streamed stdout.
    let deadline = Instant::now() + Duration::from_secs(6);
    let mut ready = false;
    while Instant::now() < deadline {
        let out = call_plugin(
            &job_dir,
            &tmp.0,
            "read_job_output",
            json!({ "job_id": job_id, "stream": "stdout" }),
        );
        if out["stdout"]
            .as_str()
            .unwrap_or("")
            .contains("GRANDCHILD_READY")
        {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(75));
    }
    assert!(ready, "grandchild did not emit GRANDCHILD_READY before cancel");

    let cancel_started = Instant::now();
    let cancelled = call_plugin(
        &job_dir,
        &tmp.0,
        "cancel_job",
        json!({ "job_id": job_id }),
    );
    let cancel_elapsed = cancel_started.elapsed();
    assert!(
        cancel_elapsed < Duration::from_secs(5),
        "cancel took too long: {cancel_elapsed:?}"
    );
    assert_eq!(cancelled["status"], "cancelled", "cancelled={cancelled}");
    assert_eq!(cancelled["cancelled"], true, "cancelled={cancelled}");
    assert_eq!(cancelled["cancel_requested"], true, "cancelled={cancelled}");
    assert_eq!(cancelled["cancel_acknowledged"], true, "cancelled={cancelled}");
    assert_eq!(cancelled["cancel_state"], "acknowledged", "cancelled={cancelled}");

    let status_after = call_plugin(
        &job_dir,
        &tmp.0,
        "job_status",
        json!({ "job_id": job_id }),
    );
    assert_eq!(status_after["termination_verified"], true, "status={status_after}");
    assert_eq!(
        status_after["escaped_descendants_possible"], false,
        "status={status_after}"
    );

    let len_after_cancel = file_len(&hb);
    assert!(len_after_cancel > 0, "expected heartbeat ticks before cancel");
    std::thread::sleep(Duration::from_millis(600));
    let len_later = file_len(&hb);
    assert_eq!(
        len_after_cancel, len_later,
        "grandchild kept writing heartbeat after JobObject cancel! before={len_after_cancel} after={len_later}"
    );
}
