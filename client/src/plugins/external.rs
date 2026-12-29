use super::{Plugin, PluginHealth, PluginManifest};
#[cfg(windows)]
use process_wrap::std::{ChildWrapper, CommandWrap, JobObject, KillOnDrop};
use serde::Deserialize;
use serde_json::{json, Value};
#[cfg(not(windows))]
use std::process::{Child, Command};
use std::{
    env, fs,
    io::{self, BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{ChildStderr, ChildStdin, ChildStdout, ExitStatus, Stdio},
    sync::mpsc,
    time::{Duration, Instant},
};

pub const SUPPORTED_PLUGIN_API_VERSION: u32 = 1;
pub const DEFAULT_PLUGIN_TIMEOUT: Duration = Duration::from_secs(15);
/// Maximum size in bytes accepted for a single plugin stdout JSON-RPC response line (256 KiB;
/// 4x the 64 KiB hub-client RPC frame cap to preserve compatibility while bounding memory).
pub const MAX_PLUGIN_RESPONSE_BYTES: usize = 256 * 1024;
const REAP_GRACE_PERIOD: Duration = Duration::from_millis(500);
const WAIT_POLL_INTERVAL: Duration = Duration::from_millis(10);

fn format_plugin_timeout_error(program: &str, timeout: Duration) -> String {
    format!(
        "plugin process ({program}) timed out after {} ms (delivery state unknown; child termination requested, verify target state before retrying)",
        timeout.as_millis()
    )
}

fn plugin_timeout() -> Duration {
    env::var("SMH_PLUGIN_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .map(|ms| Duration::from_millis(ms.clamp(50, 300_000)))
        .unwrap_or(DEFAULT_PLUGIN_TIMEOUT)
}

#[derive(Debug, Clone, Deserialize)]
pub struct ExternalPluginManifestFile {
    pub id: String,
    pub version: String,
    pub api_version: u32,
    #[serde(default = "default_min_hub")]
    pub min_hub_version: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_enabled_true")]
    pub default_enabled: bool,
    pub operations: Vec<String>,
    pub command: Vec<String>,
}

fn default_min_hub() -> String {
    "0.1.0".into()
}

fn default_enabled_true() -> bool {
    true
}

pub fn valid_semver(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

pub fn valid_plugin_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 48
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

pub fn validate_manifest(m: &ExternalPluginManifestFile) -> Result<(), String> {
    if !valid_plugin_id(&m.id) {
        return Err(format!("invalid plugin id: {}", m.id));
    }
    if m.api_version != SUPPORTED_PLUGIN_API_VERSION {
        return Err(format!(
            "incompatible api_version {} (supported: {SUPPORTED_PLUGIN_API_VERSION})",
            m.api_version
        ));
    }
    if !valid_semver(&m.version) {
        return Err(format!("invalid semver version: {}", m.version));
    }
    if !valid_semver(&m.min_hub_version) {
        return Err(format!("invalid min_hub_version: {}", m.min_hub_version));
    }
    if m.operations.is_empty() {
        return Err("plugin manifest must declare at least one operation".into());
    }
    if m.command.is_empty() || m.command[0].trim().is_empty() {
        return Err("plugin manifest must declare a non-empty command".into());
    }
    Ok(())
}

/// Runtime abstraction enabling out-of-process JSON-RPC over stdio now and WASM runtimes later.
pub trait PluginRuntime: Send {
    fn runtime_kind(&self) -> &'static str;
    fn call(&self, op: &str, args: &Value) -> Result<Value, String>;
    fn call_with_staging(
        &self,
        op: &str,
        args: &Value,
        _staging_dir: Option<&Path>,
    ) -> Result<Value, String> {
        self.call(op, args)
    }
    fn call_with_context(
        &self,
        op: &str,
        args: &Value,
        staging_dir: Option<&Path>,
        _request_id: Option<&str>,
    ) -> Result<(Value, Option<u64>), String> {
        self.call_with_staging(op, args, staging_dir)
            .map(|v| (v, None))
    }
}

pub struct StdioJsonRpcRuntime {
    dir: PathBuf,
    command: Vec<String>,
}

#[cfg(windows)]
type PluginChild = Box<dyn ChildWrapper>;
#[cfg(not(windows))]
type PluginChild = Child;

#[cfg(windows)]
fn spawn_plugin_child(
    program: &Path,
    args: &[String],
    dir: &Path,
    staging_dir: Option<&Path>,
    request_id: Option<&str>,
) -> io::Result<PluginChild> {
    let mut cmd = CommandWrap::with_new(program, |c| {
        for arg in args {
            c.arg(arg);
        }
        if let Some(d) = staging_dir {
            c.env("SMH_ARTIFACT_STAGING_DIR", d);
        } else {
            c.env_remove("SMH_ARTIFACT_STAGING_DIR");
        }
        if let Some(rid) = request_id.filter(|s| !s.trim().is_empty()) {
            c.env("SMH_REQUEST_ID", rid);
        } else {
            c.env_remove("SMH_REQUEST_ID");
        }
        c.current_dir(dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
    });
    // Wrap JobObject inside KillOnDrop so dropping the handle closes the job
    // with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE and start_kill calls TerminateJobObject.
    cmd.wrap(JobObject);
    cmd.wrap(KillOnDrop);
    cmd.spawn()
}

#[cfg(not(windows))]
fn spawn_plugin_child(
    program: &Path,
    args: &[String],
    dir: &Path,
    staging_dir: Option<&Path>,
    request_id: Option<&str>,
) -> io::Result<PluginChild> {
    let mut cmd = Command::new(program);
    for arg in args {
        cmd.arg(arg);
    }
    if let Some(d) = staging_dir {
        cmd.env("SMH_ARTIFACT_STAGING_DIR", d);
    } else {
        cmd.env_remove("SMH_ARTIFACT_STAGING_DIR");
    }
    if let Some(rid) = request_id.filter(|s| !s.trim().is_empty()) {
        cmd.env("SMH_REQUEST_ID", rid);
    } else {
        cmd.env_remove("SMH_REQUEST_ID");
    }
    cmd.current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
}

fn take_child_stderr(child: &mut PluginChild) -> Option<ChildStderr> {
    #[cfg(windows)]
    {
        child.stderr().take()
    }
    #[cfg(not(windows))]
    {
        child.stderr.take()
    }
}

fn take_child_stdin(child: &mut PluginChild) -> Option<ChildStdin> {
    #[cfg(windows)]
    {
        child.stdin().take()
    }
    #[cfg(not(windows))]
    {
        child.stdin.take()
    }
}

fn take_child_stdout(child: &mut PluginChild) -> Option<ChildStdout> {
    #[cfg(windows)]
    {
        child.stdout().take()
    }
    #[cfg(not(windows))]
    {
        child.stdout.take()
    }
}

fn wait_child_until(child: &mut PluginChild, deadline: Instant) -> io::Result<Option<ExitStatus>> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(None);
        }
        std::thread::sleep(WAIT_POLL_INTERVAL.min(remaining));
    }
}

fn reap_child(child: &mut PluginChild) {
    #[cfg(windows)]
    let _ = child.start_kill();
    #[cfg(not(windows))]
    let _ = child.kill();
    let _ = wait_child_until(child, Instant::now() + REAP_GRACE_PERIOD);
}

enum ReadLineOutcome {
    Line(String),
    TooLarge,
    Io(io::Error),
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> ReadLineOutcome {
    let mut buf = Vec::new();
    let mut limited = reader.take((max_bytes as u64).saturating_add(1));
    match limited.read_until(b'\n', &mut buf) {
        Ok(_) => {
            if buf.len() > max_bytes {
                drop(buf);
                return ReadLineOutcome::TooLarge;
            }
            match String::from_utf8(buf) {
                Ok(s) => ReadLineOutcome::Line(s),
                Err(e) => ReadLineOutcome::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("plugin stdout is not valid UTF-8: {e}"),
                )),
            }
        }
        Err(e) => ReadLineOutcome::Io(e),
    }
}

const MAX_STDERR_INSPECT_BYTES: u64 = 4096;
const MAX_STDERR_FORWARD_BYTES: usize = 1024;
const MAX_STDERR_LINE_BYTES: usize = 512;
const OPERATOR_BANNER_PREFIXES: &[&str] = &["[windows_gui_input] LOCAL NATIVE SESSION ACTIVE:"];

fn normalize_lexical_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !out.has_root() {
                    out.push(comp.as_os_str());
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    out
}

fn resolve_program_path(dir: &Path, program: &str) -> PathBuf {
    let p = Path::new(program);
    if p.is_relative() && (program.contains('/') || program.contains('\\')) {
        let abs_dir = if dir.is_absolute() {
            dir.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(dir))
                .unwrap_or_else(|_| dir.to_path_buf())
        };
        normalize_lexical_path(&abs_dir.join(p))
    } else {
        p.to_path_buf()
    }
}

fn emit_operator_banner_line<W: Write>(raw: &[u8], forwarded: &mut usize, out: &mut W) {
    let text = String::from_utf8_lossy(raw);
    let trimmed = text.trim_end_matches('\r');
    if !OPERATOR_BANNER_PREFIXES
        .iter()
        .any(|prefix| trimmed.starts_with(prefix))
    {
        return;
    }
    let mut sanitized = String::new();
    for ch in trimmed.chars() {
        if ch.is_control() {
            continue;
        }
        if sanitized.len() + ch.len_utf8() > MAX_STDERR_LINE_BYTES {
            break;
        }
        sanitized.push(ch);
    }
    if sanitized.is_empty() {
        return;
    }
    let line_bytes = sanitized.len() + 1;
    if *forwarded + line_bytes > MAX_STDERR_FORWARD_BYTES {
        return;
    }
    if writeln!(out, "{sanitized}").is_ok() {
        let _ = out.flush();
        *forwarded += line_bytes;
    }
}

/// Streams plugin stderr while draining to EOF (so noisy children never deadlock
/// on a full pipe), forwarding only explicitly allowlisted, sanitized local
/// operator status banners immediately when a complete line arrives and within
/// strict byte bounds. Arbitrary plugin stderr is never echoed.
fn drain_and_forward_operator_stderr<R: Read, W: Write>(mut reader: R, out: &mut W) {
    let mut buf = [0u8; 512];
    let mut line = Vec::with_capacity(256);
    let mut line_truncated = false;
    let mut inspected: usize = 0;
    let mut forwarded: usize = 0;

    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        if inspected >= MAX_STDERR_INSPECT_BYTES as usize {
            continue;
        }
        let take = n.min(MAX_STDERR_INSPECT_BYTES as usize - inspected);
        inspected += take;
        for &b in &buf[..take] {
            if b == b'\n' {
                emit_operator_banner_line(&line, &mut forwarded, out);
                line.clear();
                line_truncated = false;
            } else if !line_truncated {
                if line.len() < MAX_STDERR_LINE_BYTES {
                    line.push(b);
                } else {
                    line_truncated = true;
                }
            }
        }
        if inspected >= MAX_STDERR_INSPECT_BYTES as usize {
            line.clear();
            line_truncated = false;
        }
    }

    if !line.is_empty() {
        emit_operator_banner_line(&line, &mut forwarded, out);
    }
}

impl StdioJsonRpcRuntime {
    pub fn new(dir: PathBuf, command: Vec<String>) -> Self {
        Self { dir, command }
    }

    fn call_with_timeout(
        &self,
        op: &str,
        args: &Value,
        timeout: Duration,
    ) -> Result<Value, String> {
        self.call_with_limits(op, args, timeout, MAX_PLUGIN_RESPONSE_BYTES, None)
    }

    fn call_with_limits(
        &self,
        op: &str,
        args: &Value,
        timeout: Duration,
        max_response_bytes: usize,
        staging_dir: Option<&Path>,
    ) -> Result<Value, String> {
        self.call_with_limits_timed(op, args, timeout, max_response_bytes, staging_dir, None)
            .map(|(v, _)| v)
    }

    fn call_with_limits_timed(
        &self,
        op: &str,
        args: &Value,
        timeout: Duration,
        max_response_bytes: usize,
        staging_dir: Option<&Path>,
        request_id: Option<&str>,
    ) -> Result<(Value, u64), String> {
        let deadline = Instant::now() + timeout;
        let program = &self.command[0];
        let resolved_program = resolve_program_path(&self.dir, program);
        let t_spawn = Instant::now();
        let mut child = spawn_plugin_child(
            &resolved_program,
            &self.command[1..],
            &self.dir,
            staging_dir,
            request_id,
        )
        .map_err(|e| format!("failed to spawn plugin process ({program}): {e}"))?;
        let spawn_ms = t_spawn.elapsed().as_millis() as u64;

        if let Some(stderr) = take_child_stderr(&mut child) {
            std::thread::spawn(move || {
                let mut err_out = io::stderr();
                drain_and_forward_operator_stderr(stderr, &mut err_out);
            });
        }

        let req_line = format!("{}\n", json!({ "op": op, "args": args }));
        let (stdin_tx, stdin_rx) = mpsc::channel();
        if let Some(mut stdin) = take_child_stdin(&mut child) {
            std::thread::spawn(move || {
                let res = stdin
                    .write_all(req_line.as_bytes())
                    .and_then(|()| stdin.flush());
                drop(stdin);
                let _ = stdin_tx.send(res);
            });
        } else {
            let _ = stdin_tx.send(Ok(()));
        }

        let stdout = match take_child_stdout(&mut child) {
            Some(s) => s,
            None => {
                reap_child(&mut child);
                return Err("plugin stdout unavailable".to_string());
            }
        };
        let (stdout_tx, stdout_rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let outcome = read_bounded_line(&mut reader, max_response_bytes);
            let should_drain = matches!(outcome, ReadLineOutcome::Line(_));
            let _ = stdout_tx.send(outcome);
            if should_drain {
                let _ = io::copy(&mut reader, &mut io::sink());
            }
        });

        let remaining = deadline.saturating_duration_since(Instant::now());
        let line = match stdout_rx.recv_timeout(remaining) {
            Ok(ReadLineOutcome::Line(l)) => l,
            Ok(ReadLineOutcome::TooLarge) => {
                reap_child(&mut child);
                return Err(format!(
                    "plugin response exceeded maximum size of {max_response_bytes} bytes"
                ));
            }
            Ok(ReadLineOutcome::Io(e)) => {
                reap_child(&mut child);
                return Err(format!("failed to read plugin stdout: {e}"));
            }
            Err(_) => {
                reap_child(&mut child);
                return Err(format_plugin_timeout_error(program, timeout));
            }
        };

        let status = match wait_child_until(&mut child, deadline) {
            Ok(Some(status)) => status,
            Ok(None) => {
                reap_child(&mut child);
                return Err(format_plugin_timeout_error(program, timeout));
            }
            Err(e) => {
                reap_child(&mut child);
                return Err(format!("failed to wait on plugin process: {e}"));
            }
        };

        if line.trim().is_empty() {
            if let Ok(Err(e)) = stdin_rx.try_recv() {
                return Err(format!("failed to write to plugin stdin: {e}"));
            }
            return Err(format!("plugin exited ({status}) with empty response"));
        }
        let resp: Value = serde_json::from_str(line.trim())
            .map_err(|e| format!("plugin returned invalid JSON: {e}"))?;
        if resp.get("ok").and_then(Value::as_bool) == Some(true) {
            Ok((resp.get("result").cloned().unwrap_or(Value::Null), spawn_ms))
        } else {
            let err = resp
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("plugin execution failed");
            Err(err.to_string())
        }
    }
}

impl PluginRuntime for StdioJsonRpcRuntime {
    fn runtime_kind(&self) -> &'static str {
        "stdio_jsonrpc"
    }

    fn call(&self, op: &str, args: &Value) -> Result<Value, String> {
        self.call_with_timeout(op, args, plugin_timeout())
    }

    fn call_with_staging(
        &self,
        op: &str,
        args: &Value,
        staging_dir: Option<&Path>,
    ) -> Result<Value, String> {
        self.call_with_limits(
            op,
            args,
            plugin_timeout(),
            MAX_PLUGIN_RESPONSE_BYTES,
            staging_dir,
        )
    }

    fn call_with_context(
        &self,
        op: &str,
        args: &Value,
        staging_dir: Option<&Path>,
        request_id: Option<&str>,
    ) -> Result<(Value, Option<u64>), String> {
        self.call_with_limits_timed(
            op,
            args,
            plugin_timeout(),
            MAX_PLUGIN_RESPONSE_BYTES,
            staging_dir,
            request_id,
        )
        .map(|(v, spawn_ms)| (v, Some(spawn_ms)))
    }
}

pub struct ExternalPlugin {
    manifest: PluginManifest,
    name_static: &'static str,
    ops_static: &'static [&'static str],
    runtime: Box<dyn PluginRuntime>,
    default_enabled: bool,
    healthy: bool,
    health_detail: String,
}

impl ExternalPlugin {
    pub fn load_from_dir(dir: &Path) -> Result<Self, String> {
        let manifest_path = dir.join("plugin.json");
        let raw = fs::read_to_string(&manifest_path)
            .map_err(|e| format!("cannot read {}: {e}", manifest_path.display()))?;
        let parsed: ExternalPluginManifestFile = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid {}: {e}", manifest_path.display()))?;
        validate_manifest(&parsed)?;

        let runtime = Box::new(StdioJsonRpcRuntime::new(dir.to_path_buf(), parsed.command));
        // Default-disabled plugins (e.g. high-sensitivity GUI capture) must not
        // spawn child processes during discovery until explicitly opted in.
        let (healthy, health_detail) = if parsed.default_enabled {
            runtime.call("init", &json!({}))?;
            let health_res = runtime.call("health", &json!({}));
            match health_res {
                Ok(v) => (
                    v.get("status").and_then(Value::as_str) != Some("unhealthy"),
                    v.get("detail")
                        .and_then(Value::as_str)
                        .unwrap_or("ok")
                        .to_string(),
                ),
                Err(e) => (false, e),
            }
        } else {
            (
                true,
                "disabled by default (explicit opt-in required)".to_string(),
            )
        };

        let name_static: &'static str = Box::leak(parsed.id.clone().into_boxed_str());
        let ops_vec: Vec<&'static str> = parsed
            .operations
            .iter()
            .map(|o| &*Box::leak(o.clone().into_boxed_str()))
            .collect();
        let ops_static: &'static [&'static str] = Box::leak(ops_vec.into_boxed_slice());

        let manifest = PluginManifest {
            id: parsed.id,
            version: parsed.version,
            api_version: parsed.api_version,
            min_hub_version: parsed.min_hub_version,
            description: parsed.description,
            runtime: runtime.runtime_kind().into(),
            operations: parsed.operations,
        };
        Ok(Self {
            manifest,
            name_static,
            ops_static,
            runtime,
            default_enabled: parsed.default_enabled,
            healthy,
            health_detail,
        })
    }
}

impl Plugin for ExternalPlugin {
    fn name(&self) -> &'static str {
        self.name_static
    }

    fn operations(&self) -> &'static [&'static str] {
        self.ops_static
    }

    fn manifest(&self) -> PluginManifest {
        self.manifest.clone()
    }

    fn health(&self) -> PluginHealth {
        PluginHealth {
            status: if self.healthy { "healthy" } else { "degraded" }.into(),
            detail: self.health_detail.clone(),
        }
    }

    fn shutdown(&mut self) {
        let _ = self.runtime.call("shutdown", &json!({}));
    }

    fn invoke(&self, op: &str, args: &Value) -> Result<Value, String> {
        self.runtime.call(op, args)
    }

    fn default_enabled(&self) -> bool {
        self.default_enabled
    }

    fn supports_artifact_staging(&self) -> bool {
        true
    }

    fn invoke_with_staging(
        &self,
        op: &str,
        args: &Value,
        staging_dir: Option<&Path>,
    ) -> Result<Value, String> {
        self.runtime.call_with_staging(op, args, staging_dir)
    }

    fn invoke_with_context(
        &self,
        op: &str,
        args: &Value,
        staging_dir: Option<&Path>,
        request_id: Option<&str>,
    ) -> Result<(Value, Option<u64>), String> {
        self.runtime
            .call_with_context(op, args, staging_dir, request_id)
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PluginLoadError {
    pub path: String,
    pub error: String,
}

/// Discover and load all external plugins under `plugin_dir` (each subdirectory with `plugin.json`).
/// Invalid or failing plugins are isolated and returned in `errors` rather than crashing the client.
pub fn discover_plugins(plugin_dir: &Path) -> (Vec<Box<dyn Plugin>>, Vec<PluginLoadError>) {
    let mut loaded: Vec<Box<dyn Plugin>> = Vec::new();
    let mut errors: Vec<PluginLoadError> = Vec::new();
    let entries = match fs::read_dir(plugin_dir) {
        Ok(e) => e,
        Err(e) => {
            errors.push(PluginLoadError {
                path: plugin_dir.display().to_string(),
                error: format!("cannot read plugin directory: {e}"),
            });
            return (loaded, errors);
        }
    };
    let mut dirs: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    for dir in dirs {
        if !dir.join("plugin.json").exists() {
            continue;
        }
        match ExternalPlugin::load_from_dir(&dir) {
            Ok(p) => loaded.push(Box::new(p)),
            Err(error) => errors.push(PluginLoadError {
                path: dir.display().to_string(),
                error,
            }),
        }
    }
    (loaded, errors)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn python_cmd(script: &str) -> Vec<String> {
        vec!["python".to_string(), "-c".to_string(), script.to_string()]
    }

    #[test]
    fn times_out_and_kills_hung_stdio_plugin_process() {
        let rt = StdioJsonRpcRuntime::new(
            std::env::temp_dir(),
            python_cmd("import time; time.sleep(10)"),
        );
        let start = Instant::now();
        let res = rt.call_with_timeout("hang", &json!({}), Duration::from_millis(200));
        let elapsed = start.elapsed();
        assert!(res.is_err(), "expected timeout error, got {res:?}");
        let err = res.unwrap_err();
        assert!(
            err.contains("timed out") && err.contains("delivery state unknown"),
            "expected honest timeout+unknown-delivery message, got: {err}"
        );
        assert!(
            elapsed < Duration::from_secs(3),
            "hung plugin took too long to reap: {elapsed:?}"
        );
    }

    #[cfg(windows)]
    fn win_pid_is_running(pid: u32) -> bool {
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        const STILL_ACTIVE: u32 = 259;
        extern "system" {
            fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut std::ffi::c_void;
            fn GetExitCodeProcess(handle: *mut std::ffi::c_void, code: *mut u32) -> i32;
            fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
        }
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return false;
            }
            let mut code: u32 = 0;
            let ok = GetExitCodeProcess(h, &mut code);
            CloseHandle(h);
            ok != 0 && code == STILL_ACTIVE
        }
    }

    #[cfg(windows)]
    #[test]
    fn times_out_and_kills_child_and_grandchild_tree_holding_stdout() {
        let marker = std::env::temp_dir().join(format!(
            "smh-reuse005f-grandchild-{}.pid",
            std::process::id()
        ));
        let _ = fs::remove_file(&marker);
        let marker_py = marker.to_string_lossy().replace('\\', "\\\\");
        let script = format!(
            "import subprocess, sys, time\n\
             gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(15)'], stdout=sys.stdout)\n\
             open('{marker_py}', 'w').write(str(gc.pid))\n\
             time.sleep(15)\n"
        );
        let rt = StdioJsonRpcRuntime::new(std::env::temp_dir(), python_cmd(&script));
        let start = Instant::now();
        let res = rt.call_with_timeout("tree_hang", &json!({}), Duration::from_millis(600));
        let elapsed = start.elapsed();
        assert!(res.is_err(), "expected timeout error, got {res:?}");
        let err = res.unwrap_err();
        assert!(
            err.contains("timed out") && err.contains("delivery state unknown"),
            "unexpected timeout error: {err}"
        );
        assert!(
            elapsed < Duration::from_secs(3),
            "process tree took too long to reap: {elapsed:?}"
        );
        let raw_pid = fs::read_to_string(&marker).expect("grandchild pid marker should exist");
        let gc_pid: u32 = raw_pid.trim().parse().expect("valid grandchild pid");
        let _ = fs::remove_file(&marker);

        // Allow OS brief teardown window after TerminateJobObject.
        std::thread::sleep(Duration::from_millis(150));
        assert!(
            !win_pid_is_running(gc_pid),
            "grandchild PID {gc_pid} survived JobObject timeout kill!"
        );
    }

    #[cfg(windows)]
    #[test]
    fn replies_then_exits_leaving_lingering_grandchild_killed_on_timeout() {
        let marker = std::env::temp_dir().join(format!(
            "smh-reuse007f-reply-gc-{}.pid",
            std::process::id()
        ));
        let _ = fs::remove_file(&marker);
        let marker_py = marker.to_string_lossy().replace('\\', "\\\\");
        // Parent reads request, spawns detached-stdio grandchild, replies with valid JSON,
        // and exits immediately. stdout hits EOF cleanly, so only JobObject's ActiveProcesses
        // check keeps wait_child_until waiting until deadline and terminating the grandchild.
        let script = format!(
            "import subprocess, sys\n\
             sys.stdin.readline()\n\
             gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(15)'], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n\
             open('{marker_py}', 'w').write(str(gc.pid))\n\
             sys.stdout.write('{{\"ok\":true,\"result\":{{\"x\":1}}}}\\n')\n\
             sys.stdout.flush()\n"
        );
        let rt = StdioJsonRpcRuntime::new(std::env::temp_dir(), python_cmd(&script));
        let start = Instant::now();
        let res = rt.call_with_timeout("reply_exit_gc", &json!({}), Duration::from_millis(600));
        let elapsed = start.elapsed();
        assert!(res.is_err(), "expected timeout error, got {res:?}");
        let err = res.unwrap_err();
        assert!(
            err.contains("timed out") && err.contains("delivery state unknown"),
            "unexpected timeout error: {err}"
        );
        assert!(
            elapsed < Duration::from_secs(3),
            "lingering grandchild took too long to reap: {elapsed:?}"
        );
        let raw_pid = fs::read_to_string(&marker).expect("grandchild pid marker should exist");
        let gc_pid: u32 = raw_pid.trim().parse().expect("valid grandchild pid");
        let _ = fs::remove_file(&marker);

        std::thread::sleep(Duration::from_millis(150));
        assert!(
            !win_pid_is_running(gc_pid),
            "lingering grandchild PID {gc_pid} survived JobObject timeout kill after parent exit!"
        );
    }

    #[test]
    fn times_out_and_reaps_plugin_that_replies_then_hangs() {
        let rt = StdioJsonRpcRuntime::new(
            std::env::temp_dir(),
            python_cmd(
                "import sys, time; sys.stdin.readline(); sys.stdout.write('{\"ok\":true,\"result\":{\"x\":1}}\\n'); sys.stdout.flush(); time.sleep(10)",
            ),
        );
        let start = Instant::now();
        let res = rt.call_with_timeout("reply_hang", &json!({}), Duration::from_millis(250));
        let elapsed = start.elapsed();
        assert!(res.is_err(), "expected timeout error, got {res:?}");
        let err = res.unwrap_err();
        assert!(
            err.contains("timed out") && err.contains("delivery state unknown"),
            "expected honest timeout+unknown-delivery message, got: {err}"
        );
        assert!(
            elapsed < Duration::from_secs(3),
            "reply-then-hang plugin froze caller: {elapsed:?}"
        );
    }

    #[test]
    fn times_out_when_stdin_write_blocks_on_non_reading_plugin() {
        let rt = StdioJsonRpcRuntime::new(
            std::env::temp_dir(),
            python_cmd("import time; time.sleep(10)"),
        );
        let oversized = "x".repeat(256 * 1024);
        let start = Instant::now();
        let res = rt.call_with_timeout(
            "blocked_stdin",
            &json!({ "blob": oversized }),
            Duration::from_millis(250),
        );
        let elapsed = start.elapsed();
        assert!(res.is_err(), "expected timeout error, got {res:?}");
        let err = res.unwrap_err();
        assert!(
            err.contains("timed out") && err.contains("delivery state unknown"),
            "expected honest timeout+unknown-delivery message, got: {err}"
        );
        assert!(
            elapsed < Duration::from_secs(3),
            "blocked stdin write froze caller: {elapsed:?}"
        );
    }

    #[test]
    fn drains_large_stderr_without_pipe_deadlock() {
        let rt = StdioJsonRpcRuntime::new(
            std::env::temp_dir(),
            python_cmd(
                "import sys; sys.stdin.readline(); sys.stderr.write('e' * 131072); sys.stderr.flush(); sys.stdout.write('{\"ok\":true,\"result\":{\"drained\":true}}\\n'); sys.stdout.flush()",
            ),
        );
        let res = rt
            .call_with_timeout("stderr_flood", &json!({}), Duration::from_secs(5))
            .expect("stderr flood should not deadlock");
        assert_eq!(res["drained"], true);
    }

    #[test]
    fn returns_normal_bounded_response() {
        let rt = StdioJsonRpcRuntime::new(
            std::env::temp_dir(),
            python_cmd(
                "import sys; sys.stdin.readline(); sys.stdout.write('{\"ok\":true,\"result\":{\"msg\":\"ok\"}}\\n'); sys.stdout.flush()",
            ),
        );
        let res = rt
            .call_with_timeout("echo", &json!({}), Duration::from_secs(5))
            .expect("normal response should succeed");
        assert_eq!(res["msg"], "ok");

        // Also accepts a valid response at EOF without trailing newline when within limit.
        let rt_eof = StdioJsonRpcRuntime::new(
            std::env::temp_dir(),
            python_cmd(
                "import sys; sys.stdin.readline(); sys.stdout.write('{\"ok\":true,\"result\":{\"eof\":true}}'); sys.stdout.flush()",
            ),
        );
        let res_eof = rt_eof
            .call_with_timeout("echo_eof", &json!({}), Duration::from_secs(5))
            .expect("normal EOF response should succeed");
        assert_eq!(res_eof["eof"], true);
    }

    #[test]
    fn rejects_oversized_stdout_line_and_reaps_child() {
        let rt = StdioJsonRpcRuntime::new(
            std::env::temp_dir(),
            python_cmd(
                "import sys; sys.stdin.readline(); sys.stdout.write('{\"ok\":true,\"result\":\"' + ('a' * 300000) + '\"}\\n'); sys.stdout.flush()",
            ),
        );
        let start = Instant::now();
        let res = rt.call_with_timeout("oversized", &json!({}), Duration::from_secs(5));
        let elapsed = start.elapsed();
        assert!(res.is_err(), "expected size-limit error, got {res:?}");
        assert!(
            res.unwrap_err().contains("exceeded maximum size"),
            "expected size-limit message"
        );
        assert!(
            elapsed < Duration::from_secs(3),
            "oversized response rejection took too long: {elapsed:?}"
        );
    }

    #[test]
    fn rejects_unterminated_oversized_stdout_stream_and_reaps_child() {
        let rt = StdioJsonRpcRuntime::new(
            std::env::temp_dir(),
            python_cmd(
                "import sys\nchunk = 'a' * 8192\nwhile True:\n    try:\n        sys.stdout.write(chunk)\n        sys.stdout.flush()\n    except BrokenPipeError:\n        break\n",
            ),
        );
        let start = Instant::now();
        let res = rt.call_with_timeout("unterminated", &json!({}), Duration::from_secs(5));
        let elapsed = start.elapsed();
        assert!(res.is_err(), "expected size-limit error, got {res:?}");
        assert!(
            res.unwrap_err().contains("exceeded maximum size"),
            "expected size-limit message"
        );
        assert!(
            elapsed < Duration::from_secs(3),
            "unterminated oversized stream should fail fast before timeout: {elapsed:?}"
        );
    }

    #[test]
    fn resolves_relative_command_paths_against_manifest_dir() {
        let abs_dir = std::env::temp_dir()
            .join("smh-resolve-test")
            .join("plugins")
            .join("windows-gui-read");
        assert_eq!(
            resolve_program_path(&abs_dir, "../../target/debug/smh-plugin-windows-gui-read"),
            normalize_lexical_path(
                &std::env::temp_dir()
                    .join("smh-resolve-test")
                    .join("target")
                    .join("debug")
                    .join("smh-plugin-windows-gui-read")
            )
        );
        // Relative manifest dir must resolve to an absolute normalized path (no double-relative risk).
        let rel_dir = Path::new("plugins/windows-gui-read");
        let resolved_rel =
            resolve_program_path(rel_dir, "../../target/debug/smh-plugin-windows-gui-read");
        assert!(
            resolved_rel.is_absolute(),
            "expected absolute path from relative manifest dir, got {resolved_rel:?}"
        );
        assert!(
            !resolved_rel
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir)),
            "expected normalized path without '..': {resolved_rel:?}"
        );
        // Bare command names stay unchanged for PATH lookup.
        assert_eq!(
            resolve_program_path(&abs_dir, "python3"),
            PathBuf::from("python3")
        );
        // Absolute paths stay unchanged.
        let abs = std::env::temp_dir().join("smh-plugin-bin");
        assert_eq!(
            resolve_program_path(&abs_dir, abs.to_string_lossy().as_ref()),
            abs
        );
    }

    #[test]
    fn spawns_real_plugin_from_relative_manifest_dir_without_double_resolution() {
        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let unique = format!(
            "smh-rel-spawn-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        // Place fixture under ../target/<unique> so manifest_dir is genuinely relative to cwd.
        let rel_root = PathBuf::from("../target").join(&unique);
        let rel_manifest_dir = rel_root.join("plugins").join("sample-plugin");
        let bin_dir = rel_root.join("bin");
        fs::create_dir_all(&rel_manifest_dir).unwrap();
        fs::create_dir_all(&bin_dir).unwrap();
        let _guard = TempDirGuard(rel_root.clone());

        #[cfg(windows)]
        let (bin_path, rel_cmd) = {
            let p = bin_dir.join("rel_echo.cmd");
            fs::write(
                &p,
                "@echo off\r\necho {\"ok\":true,\"result\":{\"spawned\":\"relative\"}}\r\n",
            )
            .unwrap();
            (p, "../../bin/rel_echo.cmd".to_string())
        };
        #[cfg(not(windows))]
        let (bin_path, rel_cmd) = {
            use std::os::unix::fs::PermissionsExt;
            let p = bin_dir.join("rel_echo.sh");
            fs::write(
                &p,
                "#!/bin/sh\necho '{\"ok\":true,\"result\":{\"spawned\":\"relative\"}}'\n",
            )
            .unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
            (p, "../../bin/rel_echo.sh".to_string())
        };
        assert!(bin_path.exists());

        let rt = StdioJsonRpcRuntime::new(rel_manifest_dir, vec![rel_cmd]);
        let res = rt
            .call_with_timeout("ping", &json!({}), Duration::from_secs(5))
            .expect("relative manifest dir + relative command should spawn cleanly");
        assert_eq!(res["spawned"], "relative");
    }

    #[test]
    fn stderr_forwarding_emits_banner_before_eof() {
        use std::sync::{Arc, Mutex};

        struct ControlledReader {
            chunks: std::collections::VecDeque<Vec<u8>>,
            gate: Option<mpsc::Receiver<()>>,
        }
        impl Read for ControlledReader {
            fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
                if let Some(chunk) = self.chunks.pop_front() {
                    let n = chunk.len().min(dst.len());
                    dst[..n].copy_from_slice(&chunk[..n]);
                    if n < chunk.len() {
                        self.chunks.push_front(chunk[n..].to_vec());
                    }
                    return Ok(n);
                }
                if let Some(rx) = self.gate.take() {
                    let _ = rx.recv_timeout(Duration::from_secs(5));
                }
                Ok(0)
            }
        }

        struct NotifyingWriter {
            buf: Arc<Mutex<Vec<u8>>>,
            flushed_tx: mpsc::Sender<()>,
        }
        impl Write for NotifyingWriter {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                self.buf.lock().unwrap().extend_from_slice(data);
                Ok(data.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                let _ = self.flushed_tx.send(());
                Ok(())
            }
        }

        let (release_eof_tx, release_eof_rx) = mpsc::channel();
        let (flushed_tx, flushed_rx) = mpsc::channel();
        let captured = Arc::new(Mutex::new(Vec::new()));

        let mut chunks = std::collections::VecDeque::new();
        chunks.push_back(b"ignored secret line before banner\n".to_vec());
        chunks.push_back(
            b"[windows_gui_input] LOCAL NATIVE SESSION ACTIVE: hwnd=42 pid=77\n".to_vec(),
        );
        let reader = ControlledReader {
            chunks,
            gate: Some(release_eof_rx),
        };
        let mut writer = NotifyingWriter {
            buf: Arc::clone(&captured),
            flushed_tx,
        };

        let handle = std::thread::spawn(move || {
            drain_and_forward_operator_stderr(reader, &mut writer);
        });

        // Must observe flushed banner BEFORE releasing EOF.
        flushed_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("operator banner should flush before subprocess EOF");
        let early_text = String::from_utf8(captured.lock().unwrap().clone()).unwrap();
        assert!(early_text.contains("[windows_gui_input] LOCAL NATIVE SESSION ACTIVE: hwnd=42 pid=77"));
        assert!(!early_text.contains("ignored secret line"));

        let _ = release_eof_tx.send(());
        handle.join().unwrap();
    }

    #[test]
    fn stderr_forwarding_handles_oversized_and_unterminated_lines() {
        // 100 KiB unterminated arbitrary line must drain cleanly without echoing.
        let mut unterminated = vec![b'X'; 100 * 1024];
        unterminated.extend_from_slice(b"sensitive_payload_tail");
        let mut out = Vec::new();
        drain_and_forward_operator_stderr(unterminated.as_slice(), &mut out);
        assert!(out.is_empty());

        // Oversized allowlisted banner line must be truncated to MAX_STDERR_LINE_BYTES + '\n'.
        let mut long_banner =
            b"[windows_gui_input] LOCAL NATIVE SESSION ACTIVE: ".to_vec();
        long_banner.extend(std::iter::repeat_n(b'A', 1024));
        long_banner.push(b'\n');
        let mut out2 = Vec::new();
        drain_and_forward_operator_stderr(long_banner.as_slice(), &mut out2);
        let text = String::from_utf8(out2).unwrap();
        assert!(text.starts_with("[windows_gui_input] LOCAL NATIVE SESSION ACTIVE: "));
        assert_eq!(text.trim_end_matches('\n').len(), MAX_STDERR_LINE_BYTES);
    }

    #[test]
    fn stderr_forwarding_allowlists_operator_banners_and_drops_arbitrary_payloads() {
        let input = concat!(
            "secret typed text should never be echoed\n",
            "[windows_gui_input] LOCAL NATIVE SESSION ACTIVE: hwnd=123 pid=456\x1b[31m\n",
            "another arbitrary diagnostic line\n"
        );
        let mut out = Vec::new();
        drain_and_forward_operator_stderr(input.as_bytes(), &mut out);
        let rendered = String::from_utf8(out).unwrap();
        assert!(rendered.contains("[windows_gui_input] LOCAL NATIVE SESSION ACTIVE: hwnd=123 pid=456"));
        assert!(!rendered.contains("secret typed text"));
        assert!(!rendered.contains("another arbitrary"));
        assert!(!rendered.contains('\x1b'));
    }

    #[test]
    fn stderr_forwarding_bounds_and_drains_large_streams() {
        let mut big = Vec::new();
        for _ in 0..100 {
            big.extend_from_slice(
                b"[windows_gui_input] LOCAL NATIVE SESSION ACTIVE: hwnd=1 pid=2 stop=ok\n",
            );
        }
        let mut out = Vec::new();
        drain_and_forward_operator_stderr(big.as_slice(), &mut out);
        assert!(out.len() <= MAX_STDERR_FORWARD_BYTES);
        assert!(!out.is_empty());
    }
}
