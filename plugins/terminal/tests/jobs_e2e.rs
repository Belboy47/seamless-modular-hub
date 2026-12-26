use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
    let p = std::env::temp_dir().join(format!("smh-term-e2e-{tag}-{}-{ts}", std::process::id()));
    fs::create_dir_all(&p).unwrap();
    TempDirGuard(p)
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

#[test]
fn detached_job_lifecycle_streaming_dedup_and_cancel_e2e() {
    let work = temp_dir("work");
    let jobs = temp_dir("jobs");

    #[cfg(windows)]
    let fast_stream_cmd =
        "Write-Output 'chunk-alpha'; Start-Sleep -Milliseconds 350; Write-Output 'chunk-beta'; [Console]::Error.WriteLine('warn-gamma')";
    #[cfg(not(windows))]
    let fast_stream_cmd =
        "echo chunk-alpha; sleep 0.35; echo chunk-beta; echo warn-gamma >&2";

    // 1. start_job returns quickly with a job_id while child runs detached.
    let t0 = Instant::now();
    let started = call_plugin(
        &work.0,
        &jobs.0,
        "start_job",
        json!({
            "command": fast_stream_cmd,
            "idempotency_key": "build-key-001"
        }),
    );
    assert_eq!(started["ok"], true, "start_job failed: {started}");
    let start_elapsed = t0.elapsed();
    assert!(
        start_elapsed < Duration::from_secs(3),
        "start_job should return quickly, took {start_elapsed:?}"
    );
    let job_id = started["result"]["job_id"].as_str().unwrap().to_string();
    assert_eq!(started["result"]["deduplicated"], false);

    // 2. Retry with identical idempotency_key deduplicates cleanly.
    let retry = call_plugin(
        &work.0,
        &jobs.0,
        "start_job",
        json!({
            "command": fast_stream_cmd,
            "idempotency_key": "build-key-001"
        }),
    );
    assert_eq!(retry["ok"], true, "dedup retry failed: {retry}");
    assert_eq!(retry["result"]["job_id"], job_id);
    assert_eq!(retry["result"]["deduplicated"], true);

    // 3. Reusing idempotency_key with a different command fails closed.
    let mismatch = call_plugin(
        &work.0,
        &jobs.0,
        "start_job",
        json!({
            "command": "echo different-cmd",
            "idempotency_key": "build-key-001"
        }),
    );
    assert_eq!(mismatch["ok"], false);
    assert!(mismatch["error"]
        .as_str()
        .unwrap()
        .contains("idempotency_key"));

    // 4. Incrementally read stdout/stderr across multiple one-shot invocations until eof.
    let mut out_off = 0u64;
    let mut err_off = 0u64;
    let mut all_out = String::new();
    let mut all_err = String::new();
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        assert!(Instant::now() < deadline, "timed out waiting for job eof");
        let r = call_plugin(
            &work.0,
            &jobs.0,
            "read_job_output",
            json!({
                "job_id": job_id,
                "stdout_offset": out_off,
                "stderr_offset": err_off,
                "max_bytes": 512
            }),
        );
        assert_eq!(r["ok"], true, "read_job_output failed: {r}");
        let res = &r["result"];
        all_out.push_str(res["stdout"].as_str().unwrap());
        all_err.push_str(res["stderr"].as_str().unwrap());
        out_off = res["next_stdout_offset"].as_u64().unwrap();
        err_off = res["next_stderr_offset"].as_u64().unwrap();
        if res["eof"].as_bool().unwrap() {
            assert_eq!(res["status"], "ok");
            assert_eq!(res["exit_code"], 0);
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(all_out.contains("chunk-alpha"), "all_out={all_out}");
    assert!(all_out.contains("chunk-beta"), "all_out={all_out}");
    assert!(all_err.contains("warn-gamma"), "all_err={all_err}");

    // 5. Start a long-running job and cancel it cleanly.
    #[cfg(windows)]
    let long_cmd = "Write-Output 'long-start'; Start-Sleep -Seconds 30";
    #[cfg(not(windows))]
    let long_cmd = "echo long-start; sleep 30";

    let started2 = call_plugin(
        &work.0,
        &jobs.0,
        "start_job",
        json!({ "command": long_cmd }),
    );
    assert_eq!(started2["ok"], true, "start_job 2 failed: {started2}");
    let job_id2 = started2["result"]["job_id"].as_str().unwrap().to_string();

    // Wait briefly for runner to enter running state.
    let run_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < run_deadline {
        let st = call_plugin(&work.0, &jobs.0, "job_status", json!({ "job_id": job_id2 }));
        if st["result"]["status"] == "running" {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }

    let cancel_t0 = Instant::now();
    let cancelled = call_plugin(&work.0, &jobs.0, "cancel_job", json!({ "job_id": job_id2 }));
    assert_eq!(cancelled["ok"], true, "cancel_job failed: {cancelled}");
    assert_eq!(cancelled["result"]["status"], "cancelled");
    assert_eq!(cancelled["result"]["cancelled"], true);
    assert_eq!(cancelled["result"]["cancel_requested"], true);
    assert!(cancel_t0.elapsed() < Duration::from_secs(5));

    // Idempotent second cancel reports already_finished.
    let cancelled_again = call_plugin(&work.0, &jobs.0, "cancel_job", json!({ "job_id": job_id2 }));
    assert_eq!(cancelled_again["ok"], true);
    assert_eq!(cancelled_again["result"]["already_finished"], true);

    // 6. list_jobs returns both jobs.
    let listed = call_plugin(&work.0, &jobs.0, "list_jobs", json!({ "limit": 10 }));
    assert_eq!(listed["ok"], true, "list_jobs failed: {listed}");
    assert_eq!(listed["result"]["count"], 2);
}
