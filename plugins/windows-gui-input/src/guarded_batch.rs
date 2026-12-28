use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use crate::backend::{NonInterferencePreflight, UiaPreflightOutcome, VerifiedTarget};
use crate::policy::TargetWindowSpec;
use crate::uia::{
    UiaControlSelector, UiaInvokeObserveOpts, UiaObservedNode, UiaSetValueObserveOpts,
};
use crate::{
    handle_focus_window, handle_key_press, handle_mouse_click, handle_set_clipboard_text,
    handle_uia_set_value, InputBackend, LocalOperatorSession,
};

pub const MAX_GUARDED_BATCH_STEPS: usize = 16;
pub const MAX_GUARDED_BATCH_TOTAL_MS: u64 = 30_000;
pub const DEFAULT_GUARDED_BATCH_TOTAL_MS: u64 = 15_000;
pub const MAX_GUARDED_STEP_DELAY_MS: u64 = 5_000;
pub const DEFAULT_POLL_INTERVAL_MS: u64 = 100;
pub const MIN_POLL_INTERVAL_MS: u64 = 25;
pub const MAX_POLL_INTERVAL_MS: u64 = 1_000;
pub const DEFAULT_WAIT_TIMEOUT_MS: u64 = 3_000;
pub const MAX_WAIT_TIMEOUT_MS: u64 = 15_000;
pub const DEFAULT_OBSERVE_MAX_NODES: usize = 40;
pub const DEFAULT_OBSERVE_MAX_CHARS: usize = 4_000;
const FAIL_OBSERVE_MAX_TIMEOUT_MS: u64 = 1_500;
const FAIL_OBSERVE_MIN_TIMEOUT_MS: u64 = 1;

const DEFAULT_EXCLUDE_NAMES: &[&str] = &["Stop", "Steer", "Cancel"];

pub const SESSION_TX_MUTEX_NAME: &str = "Local\\smh_gui_tx_session";
const SESSION_GLOBAL_OPS: &[&str] = &["focus_window", "set_clipboard_text", "key_press", "mouse_click"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TxMutexScope {
    Session,
    Target,
}

impl TxMutexScope {
    fn parse(args: &Value) -> Result<Self, String> {
        let Some(raw) = args.get("tx_mutex_scope") else {
            return Ok(Self::Session);
        };
        let Some(s) = raw.as_str() else {
            return Err("guarded_batch 'tx_mutex_scope' must be 'session' or 'target'".to_string());
        };
        match s.trim().to_ascii_lowercase().as_str() {
            "session" => Ok(Self::Session),
            "target" => Ok(Self::Target),
            other => Err(format!(
                "guarded_batch invalid tx_mutex_scope '{other}' (expected 'session' or 'target')"
            )),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::Target => "target",
        }
    }

    fn mutex_name(self, target: &TargetWindowSpec) -> String {
        match self {
            Self::Session => SESSION_TX_MUTEX_NAME.to_string(),
            Self::Target => format!("Local\\smh_gui_tx_{}_{}", target.hwnd, target.expected_pid),
        }
    }
}

fn batch_uses_session_global_input(steps: &[GuardedStep]) -> bool {
    steps.iter().any(|s| SESSION_GLOBAL_OPS.contains(&s.op.as_str()))
}

mod clipboard_seq {
    use crate::backend::InputBackend;

    pub fn normalize(raw: u32) -> Option<u32> {
        if raw == 0 { None } else { Some(raw) }
    }

    pub fn current_for(backend: &dyn InputBackend) -> Option<u32> {
        if backend.is_mock() {
            None
        } else {
            crate::win32::current_clipboard_seq().and_then(normalize)
        }
    }

    pub fn last_set_for(backend: &dyn InputBackend) -> Option<u32> {
        if backend.is_mock() {
            None
        } else {
            crate::win32::last_set_clipboard_seq().and_then(normalize)
        }
    }
}

const ALLOWED_STEP_OPS: &[&str] = &[
    "assert_window",
    "assert_control_value",
    "focus_window",
    "set_clipboard_text",
    "uia_set_value",
    "mouse_click",
    "key_press",
    "wait_control_value",
    "wait_control_ready",
    "uia_invoke_guarded",
    "observe_window",
    "observe_control_value",
];

#[derive(Debug, Clone)]
struct GuardedStep {
    op: String,
    args: Map<String, Value>,
    delay_ms: u64,
}

#[derive(Debug, Clone)]
struct WindowGuard {
    title_exact: Option<String>,
    title_contains: Option<String>,
}

impl WindowGuard {
    fn check(&self, vt: &VerifiedTarget) -> Result<(), String> {
        if let Some(ref exact) = self.title_exact {
            if vt.title != *exact {
                return Err(format!(
                    "window title mismatch: expected exact '{exact}', actual '{}'",
                    vt.title
                ));
            }
        }
        if let Some(ref sub) = self.title_contains {
            if !vt.title.contains(sub.as_str()) {
                return Err(format!(
                    "window title mismatch: expected substring '{sub}', actual '{}'",
                    vt.title
                ));
            }
        }
        Ok(())
    }
}

fn parse_exclude_names(obj: &Map<String, Value>) -> Result<Vec<String>, String> {
    let Some(raw) = obj.get("exclude_names") else {
        return Ok(DEFAULT_EXCLUDE_NAMES.iter().map(|s| s.to_string()).collect());
    };
    let arr = raw
        .as_array()
        .ok_or_else(|| "'exclude_names' must be an array of strings".to_string())?;
    let mut out = Vec::with_capacity(arr.len());
    for v in arr {
        let s = v
            .as_str()
            .ok_or_else(|| "'exclude_names' entries must be strings".to_string())?;
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            out.push(trimmed.to_string());
        }
    }
    Ok(out)
}

fn name_is_excluded(name: &str, exclude_names: &[String]) -> bool {
    let trimmed = name.trim().to_ascii_lowercase();
    exclude_names.iter().any(|ex| {
        let e = ex.trim().to_ascii_lowercase();
        if e.is_empty() {
            return false;
        }
        if trimmed == e {
            return true;
        }
        if let Some(rest) = trimmed.strip_prefix(&e) {
            matches!(rest.chars().next(), Some(' ' | '(' | ':' | '-' | '/' | '\u{00a0}'))
        } else {
            false
        }
    })
}
// Opt-in short local named-mutex transaction guard (never held across LLM calls;
// OS auto-releases handle on process exit and next waiter gets WAIT_ABANDONED).
#[cfg(windows)]
mod tx_mutex {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    type Handle = *mut core::ffi::c_void;
    const WAIT_OBJECT_0: u32 = 0x0000_0000;
    const WAIT_ABANDONED: u32 = 0x0000_0080;
    const WAIT_TIMEOUT: u32 = 0x0000_0102;

    extern "system" {
        fn CreateMutexW(attrs: *const core::ffi::c_void, initial_owner: i32, name: *const u16) -> Handle;
        fn WaitForSingleObject(handle: Handle, timeout_ms: u32) -> u32;
        fn ReleaseMutex(handle: Handle) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
    }

    pub struct TxMutexGuard {
        handle: Handle,
        owned: bool,
        pub abandoned_recovered: bool,
    }

    impl TxMutexGuard {
        pub fn acquire(name: &str, timeout_ms: u32) -> Result<Self, &'static str> {
            let wide: Vec<u16> = OsStr::new(name).encode_wide().chain(Some(0)).collect();
            let h = unsafe { CreateMutexW(ptr::null(), 0, wide.as_ptr()) };
            if h.is_null() {
                return Err("tx_mutex_create_failed");
            }
            let wait = unsafe { WaitForSingleObject(h, timeout_ms) };
            match wait {
                WAIT_OBJECT_0 => Ok(Self { handle: h, owned: true, abandoned_recovered: false }),
                WAIT_ABANDONED => Ok(Self { handle: h, owned: true, abandoned_recovered: true }),
                WAIT_TIMEOUT => {
                    unsafe { CloseHandle(h) };
                    Err("tx_mutex_busy")
                }
                _ => {
                    unsafe { CloseHandle(h) };
                    Err("tx_mutex_wait_failed")
                }
            }
        }
    }

    impl Drop for TxMutexGuard {
        fn drop(&mut self) {
            if self.owned {
                unsafe { ReleaseMutex(self.handle) };
            }
            if !self.handle.is_null() {
                unsafe { CloseHandle(self.handle) };
            }
        }
    }
}

#[cfg(not(windows))]
mod tx_mutex {
    pub struct TxMutexGuard {
        pub abandoned_recovered: bool,
    }
    impl TxMutexGuard {
        pub fn acquire(_name: &str, _timeout_ms: u32) -> Result<Self, &'static str> {
            Ok(Self { abandoned_recovered: false })
        }
    }
}

fn parse_allowed_names(obj: &Map<String, Value>) -> Result<Option<Vec<String>>, String> {
    let Some(raw) = obj.get("allowed_names") else {
        return Ok(None);
    };
    let arr = raw
        .as_array()
        .ok_or_else(|| "'allowed_names' must be an array of strings".to_string())?;
    let mut out = Vec::with_capacity(arr.len());
    for v in arr {
        let s = v
            .as_str()
            .ok_or_else(|| "'allowed_names' entries must be strings".to_string())?;
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            out.push(trimmed.to_string());
        }
    }
    Ok(Some(out))
}

fn name_is_allowed(name: &str, allowed_names: Option<&[String]>) -> bool {
    let Some(list) = allowed_names else {
        return true;
    };
    let trimmed = name.trim();
    list.iter().any(|a| trimmed.eq_ignore_ascii_case(a.trim()))
}


fn parse_selector(obj: &Map<String, Value>, key: &str, ctx: &str) -> Result<UiaControlSelector, String> {
    let raw = obj
        .get(key)
        .ok_or_else(|| format!("{ctx} requires '{key}' object"))?;
    let sel: UiaControlSelector = serde_json::from_value(raw.clone())
        .map_err(|e| format!("{ctx} invalid '{key}': {e}"))?;
    sel.validate()?;
    Ok(sel)
}

fn parse_step_timeout_ms(obj: &Map<String, Value>, default_ms: u64) -> Result<u64, String> {
    let raw = obj.get("timeout_ms").and_then(Value::as_u64).unwrap_or(default_ms);
    if raw > MAX_WAIT_TIMEOUT_MS {
        return Err(format!("step timeout_ms must be <= {MAX_WAIT_TIMEOUT_MS}"));
    }
    Ok(raw)
}

fn parse_step_poll_ms(obj: &Map<String, Value>, default_ms: u64) -> Result<u64, String> {
    let raw = obj
        .get("poll_interval_ms")
        .and_then(Value::as_u64)
        .unwrap_or(default_ms);
    if !(MIN_POLL_INTERVAL_MS..=MAX_POLL_INTERVAL_MS).contains(&raw) {
        return Err(format!(
            "poll_interval_ms must be between {MIN_POLL_INTERVAL_MS} and {MAX_POLL_INTERVAL_MS}"
        ));
    }
    Ok(raw)
}

fn check_session_and_target(
    backend: &dyn InputBackend,
    session_loader: &dyn Fn() -> LocalOperatorSession,
    target: &TargetWindowSpec,
    guard: &WindowGuard,
    require_foreground: bool,
) -> Result<VerifiedTarget, String> {
    let session = session_loader();
    let require_native = !backend.is_mock() || session.native_execution_allowed;
    session.check_authorized_for_target(target, require_native)?;
    let vt = backend.verify_session_and_target(target)?;
    guard.check(&vt)?;
    if require_foreground {
        let fg = backend.verify_desktop_foreground()?;
        match fg {
            Some(f) if f.hwnd == target.hwnd && f.pid == target.expected_pid => {}
            Some(f) => {
                return Err(format!(
                    "foreground changed: expected hwnd={} pid={}, actual hwnd={} pid={}",
                    target.hwnd, target.expected_pid, f.hwnd, f.pid
                ));
            }
            None => return Err("no foreground window available".to_string()),
        }
    }
    Ok(vt)
}

fn remaining_ms(batch_deadline: Instant) -> Result<u64, String> {
    let now = Instant::now();
    if now >= batch_deadline {
        return Err("guarded_batch exceeded max_total_ms deadline".to_string());
    }
    Ok(batch_deadline.duration_since(now).as_millis() as u64)
}

/// Computes a bounded timeout for post-failure window observation without
/// passing `0 ms` (including sub-millisecond `as_millis()` truncation) or
/// overrunning `batch_deadline`.
fn fail_observe_timeout_ms(batch_deadline: Instant) -> Option<u64> {
    bounded_fail_observe_timeout(remaining_ms(batch_deadline).ok()?)
}

fn bounded_fail_observe_timeout(remaining_ms: u64) -> Option<u64> {
    if remaining_ms < FAIL_OBSERVE_MIN_TIMEOUT_MS {
        return None;
    }
    Some(remaining_ms.min(FAIL_OBSERVE_MAX_TIMEOUT_MS))
}

fn fail_observe_window_opt(
    backend: &dyn InputBackend,
    target: &TargetWindowSpec,
    batch_deadline: Instant,
) -> Option<Value> {
    let timeout_ms = fail_observe_timeout_ms(batch_deadline)?;
    let wobs = backend.observe_uia_window_summary_fresh(
        target,
        &UiaInvokeObserveOpts {
            max_nodes: DEFAULT_OBSERVE_MAX_NODES,
            max_chars: DEFAULT_OBSERVE_MAX_CHARS,
            interactive_only: false,
            roles: vec![],
            name_contains: None,
            timeout_ms,
        },
    );
    Some(serde_json::to_value(&wobs).unwrap_or_else(|_| json!({})))
}

fn value_matches(obs_exact: bool, obs_lf: bool, normalize_lf: bool) -> bool {
    if normalize_lf {
        obs_exact || obs_lf
    } else {
        obs_exact
    }
}

fn matching_ready_node<'a>(
    nodes: &'a [UiaObservedNode],
    selector: &UiaControlSelector,
    exclude_names: &[String],
    allowed_names: Option<&[String]>,
    require_enabled: bool,
) -> Result<Option<&'a UiaObservedNode>, String> {
    let mut matches: Vec<&UiaObservedNode> = Vec::new();
    for n in nodes {
        if !n.role.eq_ignore_ascii_case(selector.role.trim()) {
            continue;
        }
        if let Some(ref want_name) = selector.name {
            if n.name.as_deref() != Some(want_name.as_str()) {
                continue;
            }
        }
        let node_name = n.name.as_deref().unwrap_or("");
        if name_is_excluded(node_name, exclude_names) {
            continue;
        }
        if !name_is_allowed(node_name, allowed_names) {
            continue;
        }
        matches.push(n);
    }
    if matches.len() > 1 {
        return Err(format!(
            "ambiguous control match for selector (found {} matching nodes)",
            matches.len()
        ));
    }
    let Some(node) = matches.first().copied() else {
        return Ok(None);
    };
    if require_enabled && !node.is_enabled {
        return Ok(None);
    }
    Ok(Some(node))
}

#[allow(clippy::too_many_arguments)]
fn build_failure(
    backend: &dyn InputBackend,
    target: &TargetWindowSpec,
    status: &'static str,
    started: Instant,
    total_steps: usize,
    completed_steps: Vec<Value>,
    failed_idx: usize,
    failed_op: &str,
    mutated: bool,
    submission_attempted: bool,
    error: String,
    last_observation: Option<Value>,
) -> Value {
    let mut out = json!({
        "backend": backend.backend_kind(),
        "op": "guarded_batch",
        "completed": false,
        "status": status,
        "atomic": false,
        "operator_input_blocking": false,
        "mutated": mutated,
        "submission_attempted": submission_attempted,
        "target": { "hwnd": target.hwnd, "expected_pid": target.expected_pid },
        "batch_elapsed_ms": started.elapsed().as_millis() as u64,
        "total_steps": total_steps,
        "completed_count": completed_steps.len(),
        "completed_steps": completed_steps,
        "failed_step_index": failed_idx,
        "failed_op": failed_op,
        "error": error
    });
    if let Some(obs) = last_observation {
        out["observation"] = obs;
    }
    out
}

fn attach_tx_meta(
    out: &mut Value,
    scope: TxMutexScope,
    mutex_name: Option<&str>,
    abandoned_recovered: bool,
    uses_session_global_input: bool,
) {
    out["uses_session_global_input"] = json!(uses_session_global_input);
    out["tx_mutex_scope"] = json!(scope.as_str());
    out["tx_mutex_acquired"] = json!(mutex_name.is_some());
    if let Some(mname) = mutex_name {
        out["tx_mutex_name"] = json!(mname);
        out["tx_abandoned_recovered"] = json!(abandoned_recovered);
    }
}

pub fn handle_guarded_batch(
    backend: &mut dyn InputBackend,
    session_loader: &dyn Fn() -> LocalOperatorSession,
    args: &Value,
) -> Result<Value, String> {
    let started = Instant::now();
    let target_val = args
        .get("target")
        .ok_or_else(|| "guarded_batch requires explicit 'target' object with hwnd and expected_pid".to_string())?;
    let target: TargetWindowSpec = serde_json::from_value(target_val.clone())
        .map_err(|e| format!("guarded_batch invalid 'target': {e}"))?;

    let window_guard = WindowGuard {
        title_exact: args
            .get("target_title_exact")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        title_contains: args
            .get("target_title_contains")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
    };

    let max_total_ms = args
        .get("max_total_ms")
        .and_then(Value::as_u64)
        .unwrap_or(DEFAULT_GUARDED_BATCH_TOTAL_MS);
    if max_total_ms == 0 || max_total_ms > MAX_GUARDED_BATCH_TOTAL_MS {
        return Err(format!(
            "guarded_batch max_total_ms must be between 1 and {MAX_GUARDED_BATCH_TOTAL_MS}"
        ));
    }
    let default_poll_ms = args
        .get("poll_interval_ms")
        .and_then(Value::as_u64)
        .unwrap_or(DEFAULT_POLL_INTERVAL_MS);
    if !(MIN_POLL_INTERVAL_MS..=MAX_POLL_INTERVAL_MS).contains(&default_poll_ms) {
        return Err(format!(
            "guarded_batch poll_interval_ms must be between {MIN_POLL_INTERVAL_MS} and {MAX_POLL_INTERVAL_MS}"
        ));
    }

    let steps_raw = args
        .get("steps")
        .and_then(Value::as_array)
        .ok_or_else(|| "guarded_batch requires non-empty 'steps' array".to_string())?;
    if steps_raw.is_empty() || steps_raw.len() > MAX_GUARDED_BATCH_STEPS {
        return Err(format!(
            "guarded_batch 'steps' must contain between 1 and {MAX_GUARDED_BATCH_STEPS} entries"
        ));
    }

    let mut validated: Vec<GuardedStep> = Vec::with_capacity(steps_raw.len());
    for (idx, item) in steps_raw.iter().enumerate() {
        let obj = item
            .as_object()
            .ok_or_else(|| format!("guarded_batch step {idx} must be a JSON object"))?;
        let op = obj
            .get("op")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("guarded_batch step {idx} missing required string 'op'"))?;
        if !ALLOWED_STEP_OPS.contains(&op) {
            return Err(format!(
                "guarded_batch step {idx} unsupported op '{op}' (allowed: {})",
                ALLOWED_STEP_OPS.join(", ")
            ));
        }
        let delay_ms = match obj.get("delay_ms") {
            None | Some(Value::Null) => 0,
            Some(v) => {
                let d = v.as_u64().ok_or_else(|| {
                    format!("guarded_batch step {idx} 'delay_ms' must be a non-negative integer")
                })?;
                if d > MAX_GUARDED_STEP_DELAY_MS {
                    return Err(format!(
                        "guarded_batch step {idx} 'delay_ms' must be <= {MAX_GUARDED_STEP_DELAY_MS}"
                    ));
                }
                d
            }
        };
        let mut args_map = match obj.get("args") {
            Some(Value::Object(m)) => m.clone(),
            Some(_) => return Err(format!("guarded_batch step {idx} 'args' must be a JSON object")),
            None => obj.clone(),
        };
        args_map.remove("op");
        args_map.remove("delay_ms");
        validated.push(GuardedStep {
            op: op.to_string(),
            args: args_map,
            delay_ms,
        });
    }

    let use_tx_mutex = args.get("use_tx_mutex").and_then(Value::as_bool).unwrap_or(false);
    let tx_mutex_scope = TxMutexScope::parse(args)?;
    let tx_mutex_timeout_ms = args
        .get("tx_mutex_timeout_ms")
        .and_then(Value::as_u64)
        .unwrap_or(2_000)
        .clamp(50, 5_000) as u32;
    let fail_on_abandoned = args
        .get("fail_on_abandoned")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let observe_on_failure = args
        .get("observe_on_failure")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let uses_session_global_input = batch_uses_session_global_input(&validated);
    if use_tx_mutex && tx_mutex_scope == TxMutexScope::Target && uses_session_global_input {
        return Err(
            "guarded_batch tx_mutex_scope='target' is not permitted for session-global ops (focus_window, set_clipboard_text, key_press, mouse_click); use 'session'"
                .to_string(),
        );
    }
    let mut tx_abandoned_recovered = false;
    let tx_mutex_name = if use_tx_mutex {
        Some(tx_mutex_scope.mutex_name(&target))
    } else {
        None
    };
    let _tx_guard = if let Some(ref mname) = tx_mutex_name {
        match tx_mutex::TxMutexGuard::acquire(mname, tx_mutex_timeout_ms) {
            Ok(g) => {
                if g.abandoned_recovered {
                    if fail_on_abandoned {
                        let mut fail = build_failure(
                            backend,
                            &target,
                            "tx_abandoned",
                            started,
                            validated.len(),
                            vec![],
                            0,
                            &validated[0].op,
                            false,
                            false,
                            format!(
                                "previous {}-scoped transaction mutex owner exited abnormally (WAIT_ABANDONED); failing closed",
                                tx_mutex_scope.as_str()
                            ),
                            None,
                        );
                        fail["tx_mutex_scope"] = json!(tx_mutex_scope.as_str());
                        fail["tx_mutex_name"] = json!(mname);
                        fail["tx_abandoned_recovered"] = json!(true);
                        fail["uses_session_global_input"] = json!(uses_session_global_input);
                        return Ok(fail);
                    }
                    tx_abandoned_recovered = true;
                }
                Some(g)
            }
            Err(code) => {
                let mut fail = build_failure(
                    backend,
                    &target,
                    if code == "tx_mutex_busy" { "tx_busy" } else { "session_denied" },
                    started,
                    validated.len(),
                    vec![],
                    0,
                    &validated[0].op,
                    false,
                    false,
                    format!(
                        "failed to acquire {}-scoped local transaction mutex ({code})",
                        tx_mutex_scope.as_str()
                    ),
                    None,
                );
                fail["tx_mutex_scope"] = json!(tx_mutex_scope.as_str());
                fail["tx_mutex_name"] = json!(mname);
                fail["tx_mutex_acquired"] = json!(false);
                fail["uses_session_global_input"] = json!(uses_session_global_input);
                return Ok(fail);
            }
        }
    } else {
        None
    };

    let batch_deadline = started + Duration::from_millis(max_total_ms);
    if let Err(err) = check_session_and_target(backend, session_loader, &target, &window_guard, false) {
        let mut fail = build_failure(
            backend,
            &target,
            "session_denied",
            started,
            validated.len(),
            vec![],
            0,
            &validated[0].op,
            false,
            false,
            err,
            None,
        );
        attach_tx_meta(
            &mut fail,
            tx_mutex_scope,
            tx_mutex_name.as_deref(),
            tx_abandoned_recovered,
            uses_session_global_input,
        );
        return Ok(fail);
    }

    let total_steps = validated.len();
    let mut completed_steps: Vec<Value> = Vec::with_capacity(total_steps);
    let mut mutated = false;
    let mut submission_attempted = false;
    let mut last_observation: Option<Value> = None;
    let mut expected_clipboard_seq: Option<u32> = None;
    let mut clipboard_set_in_batch = false;

    for (idx, step) in validated.into_iter().enumerate() {
        let step_started = Instant::now();
        let ctx = format!("guarded_batch step {idx} ({})", step.op);

        if let Err(err) = remaining_ms(batch_deadline) {
            let status = if submission_attempted {
                "uncertain_mutation"
            } else if mutated {
                "partial_failure"
            } else {
                "timed_out"
            };
            let mut fail = build_failure(
                backend,
                &target,
                status,
                started,
                total_steps,
                completed_steps,
                idx,
                &step.op,
                mutated,
                submission_attempted,
                err,
                last_observation,
            );
            attach_tx_meta(
                &mut fail,
                tx_mutex_scope,
                tx_mutex_name.as_deref(),
                tx_abandoned_recovered,
                uses_session_global_input,
            );
            return Ok(fail);
        }

        let req_fg = step
            .args
            .get("require_foreground")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if let Err(err) =
            check_session_and_target(backend, session_loader, &target, &window_guard, req_fg)
        {
            let status = if submission_attempted {
                "uncertain_mutation"
            } else if mutated {
                "partial_failure"
            } else {
                "failed_before_mutation"
            };
            let mut fail = build_failure(
                backend,
                &target,
                status,
                started,
                total_steps,
                completed_steps,
                idx,
                &step.op,
                mutated,
                submission_attempted,
                err,
                last_observation,
            );
            attach_tx_meta(
                &mut fail,
                tx_mutex_scope,
                tx_mutex_name.as_deref(),
                tx_abandoned_recovered,
                uses_session_global_input,
            );
            return Ok(fail);
        }
        let step_outcome: Result<(Value, u32), (String, &'static str)> = match step.op.as_str() {
            "assert_window" => {
                let sg = WindowGuard {
                    title_exact: step
                        .args
                        .get("title_exact")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                    title_contains: step
                        .args
                        .get("title_contains")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                };
                match check_session_and_target(backend, session_loader, &target, &sg, req_fg) {
                    Ok(vt) => Ok((
                        json!({
                            "hwnd": vt.hwnd,
                            "pid": vt.pid,
                            "title": vt.title,
                            "class_name": vt.class_name
                        }),
                        1,
                    )),
                    Err(e) => Err((e, "failed_before_mutation")),
                }
            }
            "assert_control_value" | "wait_control_value" => {
                let is_wait = step.op == "wait_control_value";
                let selector = parse_selector(&step.args, "selector", &ctx)?;
                let expected = step
                    .args
                    .get("expected_value")
                    .and_then(Value::as_str)
                    .ok_or_else(|| format!("{ctx} requires string 'expected_value'"))?;
                let normalize_lf = step
                    .args
                    .get("normalize_line_endings")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let timeout_ms = parse_step_timeout_ms(
                    &step.args,
                    if is_wait { DEFAULT_WAIT_TIMEOUT_MS } else { 0 },
                )?;
                let poll_ms = parse_step_poll_ms(&step.args, default_poll_ms)?;
                let step_deadline = if is_wait {
                    (Instant::now() + Duration::from_millis(timeout_ms)).min(batch_deadline)
                } else {
                    batch_deadline
                };
                let mut attempts: u32 = 0;
                loop {
                    attempts += 1;
                    if let Err(e) = check_session_and_target(backend, session_loader, &target, &window_guard, req_fg) {
                        break Err((e, if mutated { "partial_failure" } else { "failed_before_mutation" }));
                    }
                    let rem = match remaining_ms(batch_deadline) {
                        Ok(ms) => ms,
                        Err(e) => {
                            break Err((
                                e,
                                if submission_attempted {
                                    "uncertain_mutation"
                                } else if mutated {
                                    "partial_failure"
                                } else {
                                    "timed_out"
                                },
                            ));
                        }
                    };
                    let obs_timeout = rem.clamp(100, 3_000);
                    let obs = backend.observe_uia_control_value_fresh(
                        &target,
                        &selector,
                        expected,
                        &UiaSetValueObserveOpts { timeout_ms: obs_timeout },
                    );
                    if obs.status == "ok"
                        && value_matches(obs.exact_match, obs.normalized_lf_match, normalize_lf)
                    {
                        let v = serde_json::to_value(&obs).unwrap_or_else(|_| json!({}));
                        last_observation = Some(v.clone());
                        break Ok((v, attempts));
                    }
                    if !is_wait || Instant::now() >= step_deadline {
                        let status = if submission_attempted {
                            "uncertain_mutation"
                        } else if mutated {
                            "partial_failure"
                        } else {
                            "failed_before_mutation"
                        };
                        break Err((
                            format!(
                                "{ctx} predicate not satisfied (status={}, exact_match={}, normalized_lf_match={}, expected_bytes={}, actual_bytes={:?})",
                                obs.status,
                                obs.exact_match,
                                obs.normalized_lf_match,
                                obs.expected_utf8_bytes,
                                obs.actual_utf8_bytes
                            ),
                            status,
                        ));
                    }
                    let sleep_ms = (step_deadline
                        .saturating_duration_since(Instant::now())
                        .as_millis() as u64)
                        .min(poll_ms);
                    if sleep_ms > 0 {
                        thread::sleep(Duration::from_millis(sleep_ms));
                    }
                }
            }
            "wait_control_ready" => {
                let selector = parse_selector(&step.args, "selector", &ctx)?;
                let exclude_names = parse_exclude_names(&step.args)?;
                let allowed_names = parse_allowed_names(&step.args)?;
                let require_enabled = step
                    .args
                    .get("require_enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let timeout_ms = parse_step_timeout_ms(&step.args, DEFAULT_WAIT_TIMEOUT_MS)?;
                let poll_ms = parse_step_poll_ms(&step.args, default_poll_ms)?;
                let step_deadline = (Instant::now() + Duration::from_millis(timeout_ms)).min(batch_deadline);
                let mut attempts: u32 = 0;
                loop {
                    attempts += 1;
                    if let Err(e) = check_session_and_target(backend, session_loader, &target, &window_guard, req_fg) {
                        break Err((e, if mutated { "partial_failure" } else { "failed_before_mutation" }));
                    }
                    let rem = match remaining_ms(batch_deadline) {
                        Ok(ms) => ms,
                        Err(e) => {
                            break Err((
                                e,
                                if mutated { "partial_failure" } else { "timed_out" },
                            ));
                        }
                    };
                    let obs_timeout = rem.clamp(100, 3_000);
                    let obs = backend.observe_uia_window_summary_fresh(
                        &target,
                        &UiaInvokeObserveOpts {
                            max_nodes: DEFAULT_OBSERVE_MAX_NODES,
                            max_chars: DEFAULT_OBSERVE_MAX_CHARS,
                            interactive_only: false,
                            roles: vec![selector.role.clone()],
                            name_contains: None,
                            timeout_ms: obs_timeout,
                        },
                    );
                    match matching_ready_node(&obs.nodes, &selector, &exclude_names, allowed_names.as_deref(), require_enabled) {
                        Ok(Some(node)) => {
                            break Ok((
                                json!({
                                    "ready": true,
                                    "role": node.role,
                                    "name": node.name,
                                    "is_enabled": node.is_enabled
                                }),
                                attempts,
                            ));
                        }
                        Ok(None) => {}
                        Err(e) => {
                            break Err((e, if mutated { "partial_failure" } else { "failed_before_mutation" }));
                        }
                    }
                    if Instant::now() >= step_deadline {
                        break Err((
                            format!("{ctx} timed out after {timeout_ms}ms waiting for enabled non-excluded control"),
                            if mutated { "partial_failure" } else { "failed_before_mutation" },
                        ));
                    }
                    let sleep_ms = (step_deadline
                        .saturating_duration_since(Instant::now())
                        .as_millis() as u64)
                        .min(poll_ms);
                    if sleep_ms > 0 {
                        thread::sleep(Duration::from_millis(sleep_ms));
                    }
                }
            }
            "focus_window" => {
                if let Err(e) = remaining_ms(batch_deadline) {
                    Err((e, if mutated { "partial_failure" } else { "timed_out" }))
                } else {
                    let mut merged = step.args.clone();
                    merged.insert("hwnd".to_string(), json!(target.hwnd));
                    merged.insert("expected_pid".to_string(), json!(target.expected_pid));
                    match handle_focus_window(backend, session_loader, &Value::Object(merged)) {
                        Ok(res) => {
                            mutated = true;
                            Ok((res, 1))
                        }
                        Err(e) => Err((e, if mutated { "partial_failure" } else { "failed_before_mutation" })),
                    }
                }
            }
            "set_clipboard_text" => {
                if let Err(e) = remaining_ms(batch_deadline) {
                    Err((e, if mutated { "partial_failure" } else { "timed_out" }))
                } else {
                    match handle_set_clipboard_text(backend, session_loader, &Value::Object(step.args.clone())) {
                        Ok(mut res) => {
                            mutated = true;
                            clipboard_set_in_batch = true;
                            expected_clipboard_seq = clipboard_seq::last_set_for(backend);
                            if let Some(seq) = expected_clipboard_seq {
                                res["clipboard_seq"] = json!(seq);
                            }
                            Ok((res, 1))
                        }
                        Err(e) => Err((e, if mutated { "partial_failure" } else { "failed_before_mutation" })),
                    }
                }
            }
            "uia_set_value" => {
                if let Err(e) = remaining_ms(batch_deadline) {
                    Err((e, if mutated { "partial_failure" } else { "timed_out" }))
                } else {
                    let mut merged = step.args.clone();
                    merged.insert("target".to_string(), target_val.clone());
                    match handle_uia_set_value(backend, session_loader, &Value::Object(merged)) {
                        Ok(res) => {
                            mutated = true;
                            Ok((res, 1))
                        }
                        Err(e) => Err((e, if mutated { "partial_failure" } else { "failed_before_mutation" })),
                    }
                }
            }
            "mouse_click" => {
                if let Err(e) = remaining_ms(batch_deadline) {
                    Err((e, if mutated { "partial_failure" } else { "timed_out" }))
                } else {
                    let mut merged = step.args.clone();
                    merged.insert("target".to_string(), target_val.clone());
                    match handle_mouse_click(backend, session_loader, &Value::Object(merged)) {
                        Ok(res) => {
                            mutated = true;
                            Ok((res, 1))
                        }
                        Err(e) => Err((e, if mutated { "partial_failure" } else { "failed_before_mutation" })),
                    }
                }
            }
            "key_press" => {
                if let Err(e) = remaining_ms(batch_deadline) {
                    Err((e, if mutated { "partial_failure" } else { "timed_out" }))
                } else {
                let verify_clip_seq = step
                    .args
                    .get("verify_clipboard_seq")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                if verify_clip_seq && clipboard_set_in_batch && !backend.is_mock() {
                    let seq_err = match (expected_clipboard_seq, clipboard_seq::current_for(backend)) {
                        (Some(exp_seq), Some(cur_seq)) if cur_seq == exp_seq => None,
                        (Some(exp_seq), Some(cur_seq)) => Some((
                            format!("clipboard sequence changed before key_press (expected={exp_seq}, actual={cur_seq})"),
                            Some(exp_seq),
                            Some(cur_seq),
                        )),
                        (Some(exp_seq), None) => Some((
                            format!("clipboard sequence unavailable (0/no-access) before key_press (expected={exp_seq})"),
                            Some(exp_seq),
                            None,
                        )),
                        (None, cur_seq) => Some((
                            "clipboard sequence unavailable (0/no-access) after set_clipboard_text".to_string(),
                            None,
                            cur_seq,
                        )),
                    };
                    if let Some((msg, exp_opt, cur_opt)) = seq_err {
                        let fail_obs = if observe_on_failure {
                            fail_observe_window_opt(backend, &target, batch_deadline)
                                .or(last_observation)
                        } else {
                            last_observation
                        };
                        let mut fail = build_failure(
                            backend,
                            &target,
                            if mutated { "partial_failure" } else { "failed_before_mutation" },
                            started,
                            total_steps,
                            completed_steps,
                            idx,
                            &step.op,
                            mutated,
                            submission_attempted,
                            msg,
                            fail_obs,
                        );
                        if let Some(exp_seq) = exp_opt {
                            fail["clipboard_seq_expected"] = json!(exp_seq);
                        }
                        if let Some(cur_seq) = cur_opt {
                            fail["clipboard_seq_actual"] = json!(cur_seq);
                        }
                        attach_tx_meta(
                            &mut fail,
                            tx_mutex_scope,
                            tx_mutex_name.as_deref(),
                            tx_abandoned_recovered,
                            uses_session_global_input,
                        );
                        return Ok(fail);
                    }
                }
                if let Some(expected_clip) = step.args.get("expected_clipboard_text").and_then(Value::as_str) {
                    let clip_err = match backend.get_clipboard_text() {
                        Ok(Some(actual)) if actual == expected_clip => None,
                        Ok(Some(_)) => Some("clipboard text changed before key_press".to_string()),
                        Ok(None) => Some("clipboard is empty before key_press".to_string()),
                        Err(e) => Some(format!("clipboard check failed before key_press: {e}")),
                    };
                    if let Some(msg) = clip_err {
                        let fail_obs = if observe_on_failure {
                            fail_observe_window_opt(backend, &target, batch_deadline)
                                .or(last_observation)
                        } else {
                            last_observation
                        };
                        let mut fail = build_failure(
                            backend,
                            &target,
                            if mutated { "partial_failure" } else { "failed_before_mutation" },
                            started,
                            total_steps,
                            completed_steps,
                            idx,
                            &step.op,
                            mutated,
                            submission_attempted,
                            msg,
                            fail_obs,
                        );
                        attach_tx_meta(
                            &mut fail,
                            tx_mutex_scope,
                            tx_mutex_name.as_deref(),
                            tx_abandoned_recovered,
                            uses_session_global_input,
                        );
                        return Ok(fail);
                    }
                }
                let mut merged = step.args.clone();
                merged.remove("expected_clipboard_text");
                merged.remove("verify_clipboard_seq");
                merged.insert("target".to_string(), target_val.clone());
                match handle_key_press(backend, session_loader, &Value::Object(merged)) {
                    Ok(res) => {
                        mutated = true;
                        Ok((res, 1))
                    }
                    Err(e) => Err((e, if mutated { "partial_failure" } else { "failed_before_mutation" })),
                }
                }
            }
            "uia_invoke_guarded" => {
                let selector = parse_selector(&step.args, "selector", &ctx)?;
                let exclude_names = parse_exclude_names(&step.args)?;
                let allowed_names = parse_allowed_names(&step.args)?;
                if selector.name.as_deref().unwrap_or("").trim().is_empty()
                    && allowed_names.as_deref().is_none_or(|a| a.is_empty())
                {
                    return Err(format!("{ctx} requires explicit selector.name or non-empty allowed_names"));
                }
                let require_enabled = step
                    .args
                    .get("require_enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let timeout_ms = parse_step_timeout_ms(&step.args, DEFAULT_WAIT_TIMEOUT_MS)?;
                let poll_ms = parse_step_poll_ms(&step.args, default_poll_ms)?;
                let normalize_lf = step
                    .args
                    .get("normalize_line_endings")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let verify_draft_sel = if step
                    .args
                    .get("verify_draft_selector")
                    .is_some_and(|v| !v.is_null())
                {
                    Some(parse_selector(&step.args, "verify_draft_selector", &ctx)?)
                } else {
                    None
                };
                let verify_draft_val = step.args.get("verify_draft_value").and_then(Value::as_str);

                let step_deadline = (Instant::now() + Duration::from_millis(timeout_ms)).min(batch_deadline);
                let mut attempts: u32 = 0;
                let ready_node = loop {
                    attempts += 1;
                    if let Err(e) = check_session_and_target(backend, session_loader, &target, &window_guard, req_fg) {
                        break Err((e, if mutated { "partial_failure" } else { "failed_before_mutation" }));
                    }
                    let rem = match remaining_ms(batch_deadline) {
                        Ok(ms) => ms,
                        Err(e) => {
                            break Err((
                                e,
                                if mutated { "partial_failure" } else { "timed_out" },
                            ));
                        }
                    };
                    let obs_timeout = rem.clamp(100, 3_000);
                    let obs = backend.observe_uia_window_summary_fresh(
                        &target,
                        &UiaInvokeObserveOpts {
                            max_nodes: DEFAULT_OBSERVE_MAX_NODES,
                            max_chars: DEFAULT_OBSERVE_MAX_CHARS,
                            interactive_only: false,
                            roles: vec![selector.role.clone()],
                            name_contains: None,
                            timeout_ms: obs_timeout,
                        },
                    );
                    match matching_ready_node(&obs.nodes, &selector, &exclude_names, allowed_names.as_deref(), require_enabled) {
                        Ok(Some(node)) => break Ok(node.clone()),
                        Ok(None) => {}
                        Err(e) => {
                            break Err((e, if mutated { "partial_failure" } else { "failed_before_mutation" }));
                        }
                    }
                    if Instant::now() >= step_deadline {
                        break Err((
                            format!("{ctx} refused: no enabled non-excluded control matched before {timeout_ms}ms"),
                            if mutated { "partial_failure" } else { "failed_before_mutation" },
                        ));
                    }
                    let sleep_ms = (step_deadline
                        .saturating_duration_since(Instant::now())
                        .as_millis() as u64)
                        .min(poll_ms);
                    if sleep_ms > 0 {
                        thread::sleep(Duration::from_millis(sleep_ms));
                    }
                };
                let ready_node = match ready_node {
                    Ok(n) => n,
                    Err((e, st)) => {
                        let mut fail = build_failure(
                            backend,
                            &target,
                            st,
                            started,
                            total_steps,
                            completed_steps,
                            idx,
                            &step.op,
                            mutated,
                            submission_attempted,
                            e,
                            last_observation,
                        );
                        attach_tx_meta(
                            &mut fail,
                            tx_mutex_scope,
                            tx_mutex_name.as_deref(),
                            tx_abandoned_recovered,
                            uses_session_global_input,
                        );
                        return Ok(fail);
                    }
                };

                if let (Some(dsel), Some(dval)) = (verify_draft_sel.as_ref(), verify_draft_val) {
                    let rem = match remaining_ms(batch_deadline) {
                        Ok(ms) => ms,
                        Err(e) => {
                            let mut fail = build_failure(
                                backend,
                                &target,
                                if mutated { "partial_failure" } else { "timed_out" },
                                started,
                                total_steps,
                                completed_steps,
                                idx,
                                &step.op,
                                mutated,
                                submission_attempted,
                                e,
                                last_observation,
                            );
                            attach_tx_meta(
                                &mut fail,
                                tx_mutex_scope,
                                tx_mutex_name.as_deref(),
                                tx_abandoned_recovered,
                                uses_session_global_input,
                            );
                            return Ok(fail);
                        }
                    };
                    let obs_timeout = rem.clamp(100, 3_000);
                    let obs = backend.observe_uia_control_value_fresh(
                        &target,
                        dsel,
                        dval,
                        &UiaSetValueObserveOpts { timeout_ms: obs_timeout },
                    );
                    if !(obs.status == "ok"
                        && value_matches(obs.exact_match, obs.normalized_lf_match, normalize_lf))
                    {
                        let fail_obs = if observe_on_failure {
                            let draft_val = serde_json::to_value(&obs).unwrap_or_else(|_| json!({}));
                            match fail_observe_window_opt(backend, &target, batch_deadline) {
                                Some(wval) => Some(json!({
                                    "draft": draft_val,
                                    "window": wval
                                })),
                                None => Some(draft_val),
                            }
                        } else {
                            Some(serde_json::to_value(&obs).unwrap_or_else(|_| json!({})))
                        };
                        let mut fail = build_failure(
                            backend,
                            &target,
                            if mutated { "partial_failure" } else { "failed_before_mutation" },
                            started,
                            total_steps,
                            completed_steps,
                            idx,
                            &step.op,
                            mutated,
                            submission_attempted,
                            format!(
                                "{ctx} refused: draft mismatch right before invoke (status={}, exact_match={}, normalized_lf_match={})",
                                obs.status, obs.exact_match, obs.normalized_lf_match
                            ),
                            fail_obs,
                        );
                        attach_tx_meta(
                            &mut fail,
                            tx_mutex_scope,
                            tx_mutex_name.as_deref(),
                            tx_abandoned_recovered,
                            uses_session_global_input,
                        );
                        return Ok(fail);
                    }
                }

                if let Err(e) = check_session_and_target(backend, session_loader, &target, &window_guard, req_fg) {
                    let mut fail = build_failure(
                        backend,
                        &target,
                        if mutated { "partial_failure" } else { "failed_before_mutation" },
                        started,
                        total_steps,
                        completed_steps,
                        idx,
                        &step.op,
                        mutated,
                        submission_attempted,
                        e,
                        last_observation,
                    );
                    attach_tx_meta(
                        &mut fail,
                        tx_mutex_scope,
                        tx_mutex_name.as_deref(),
                        tx_abandoned_recovered,
                        uses_session_global_input,
                    );
                    return Ok(fail);
                }

                let ready_name = ready_node.name.as_deref().unwrap_or("");
                if name_is_excluded(ready_name, &exclude_names)
                    || !name_is_allowed(ready_name, allowed_names.as_deref())
                {
                    let mut fail = build_failure(
                        backend,
                        &target,
                        if mutated { "partial_failure" } else { "failed_before_mutation" },
                        started,
                        total_steps,
                        completed_steps,
                        idx,
                        &step.op,
                        mutated,
                        submission_attempted,
                        format!("{ctx} refused excluded control '{ready_name}'"),
                        last_observation,
                    );
                    attach_tx_meta(
                        &mut fail,
                        tx_mutex_scope,
                        tx_mutex_name.as_deref(),
                        tx_abandoned_recovered,
                        uses_session_global_input,
                    );
                    return Ok(fail);
                }

                let invoke_sel = UiaControlSelector {
                    role: ready_node.role.clone(),
                    name: ready_node.name.clone().or_else(|| selector.name.clone()),
                    automation_id: selector.automation_id.clone(),
                    expected_bounds_px: selector.expected_bounds_px,
                    expected_runtime_id: selector.expected_runtime_id.clone(),
                };
                let preflight = NonInterferencePreflight {
                    require_target_foreground: req_fg,
                    ..NonInterferencePreflight::default()
                };
                let require_native = !backend.is_mock() || session_loader().native_execution_allowed;
                let recheck = || -> Result<(), String> {
                    let s = session_loader();
                    s.check_authorized_for_target(&target, require_native)?;
                    Ok(())
                };
                let inv_rem = match remaining_ms(batch_deadline) {
                    Ok(ms) => ms,
                    Err(e) => {
                        let mut fail = build_failure(
                            backend,
                            &target,
                            if mutated { "partial_failure" } else { "timed_out" },
                            started,
                            total_steps,
                            completed_steps,
                            idx,
                            &step.op,
                            mutated,
                            false,
                            e,
                            last_observation,
                        );
                        attach_tx_meta(
                            &mut fail,
                            tx_mutex_scope,
                            tx_mutex_name.as_deref(),
                            tx_abandoned_recovered,
                            uses_session_global_input,
                        );
                        return Ok(fail);
                    }
                };
                let inv_timeout = inv_rem.clamp(100, 5_000);
                submission_attempted = true;
                match backend.uia_invoke(&target, &invoke_sel, inv_timeout, &preflight, &recheck) {
                    Ok(UiaPreflightOutcome::Executed((_vt, was_fg, outcome))) => {
                        mutated = true;
                        Ok((
                            json!({
                                "invoked": true,
                                "was_foreground": was_fg,
                                "control_name": ready_node.name,
                                "control_role": ready_node.role,
                                "outcome": outcome
                            }),
                            attempts,
                        ))
                    }
                    Ok(UiaPreflightOutcome::Denied(denial)) => {
                        submission_attempted = false;
                        Err((
                            format!("{ctx} denied by preflight: {}", denial.reason),
                            if mutated { "partial_failure" } else { "failed_before_mutation" },
                        ))
                    }
                    Err(e) => {
                        mutated = true;
                        Err((
                            format!("{ctx} invoke failed after dispatch attempt (no auto-retry): {e}"),
                            "uncertain_mutation",
                        ))
                    }
                }
            }
            "observe_window" => {
                let max_nodes = step
                    .args
                    .get("max_nodes")
                    .and_then(Value::as_u64)
                    .map(|n| n.clamp(1, 200) as usize)
                    .unwrap_or(DEFAULT_OBSERVE_MAX_NODES);
                let max_chars = step
                    .args
                    .get("max_chars")
                    .and_then(Value::as_u64)
                    .map(|n| n.clamp(64, 16_000) as usize)
                    .unwrap_or(DEFAULT_OBSERVE_MAX_CHARS);
                let interactive_only = step
                    .args
                    .get("interactive_only")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let obs_rem = match remaining_ms(batch_deadline) {
                    Ok(ms) => ms,
                    Err(e) => {
                        let mut fail = build_failure(
                            backend,
                            &target,
                            if mutated { "partial_failure" } else { "timed_out" },
                            started,
                            total_steps,
                            completed_steps,
                            idx,
                            &step.op,
                            mutated,
                            submission_attempted,
                            e,
                            last_observation,
                        );
                        attach_tx_meta(
                            &mut fail,
                            tx_mutex_scope,
                            tx_mutex_name.as_deref(),
                            tx_abandoned_recovered,
                            uses_session_global_input,
                        );
                        return Ok(fail);
                    }
                };
                let obs_timeout = obs_rem.clamp(100, 5_000);
                let obs = backend.observe_uia_window_summary_fresh(
                    &target,
                    &UiaInvokeObserveOpts {
                        max_nodes,
                        max_chars,
                        interactive_only,
                        roles: vec![],
                        name_contains: None,
                        timeout_ms: obs_timeout,
                    },
                );
                let v = serde_json::to_value(&obs).unwrap_or_else(|_| json!({}));
                last_observation = Some(v.clone());
                Ok((v, 1))
            }
            "observe_control_value" => {
                let selector = parse_selector(&step.args, "selector", &ctx)?;
                let expected = step
                    .args
                    .get("expected_value")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let obs_rem = match remaining_ms(batch_deadline) {
                    Ok(ms) => ms,
                    Err(e) => {
                        let mut fail = build_failure(
                            backend,
                            &target,
                            if mutated { "partial_failure" } else { "timed_out" },
                            started,
                            total_steps,
                            completed_steps,
                            idx,
                            &step.op,
                            mutated,
                            submission_attempted,
                            e,
                            last_observation,
                        );
                        attach_tx_meta(
                            &mut fail,
                            tx_mutex_scope,
                            tx_mutex_name.as_deref(),
                            tx_abandoned_recovered,
                            uses_session_global_input,
                        );
                        return Ok(fail);
                    }
                };
                let obs_timeout = obs_rem.clamp(100, 5_000);
                let obs = backend.observe_uia_control_value_fresh(
                    &target,
                    &selector,
                    expected,
                    &UiaSetValueObserveOpts { timeout_ms: obs_timeout },
                );
                let v = serde_json::to_value(&obs).unwrap_or_else(|_| json!({}));
                last_observation = Some(v.clone());
                Ok((v, 1))
            }
            _ => unreachable!(),
        };

        match step_outcome {
            Ok((res, attempts)) => {
                completed_steps.push(json!({
                    "index": idx,
                    "op": step.op,
                    "elapsed_ms": step_started.elapsed().as_millis() as u64,
                    "poll_attempts": attempts,
                    "result": res
                }));
                if step.delay_ms > 0 && idx + 1 < total_steps {
                    let rem = remaining_ms(batch_deadline).unwrap_or(0);
                    let wait_ms = rem.min(step.delay_ms);
                    if wait_ms > 0 {
                        thread::sleep(Duration::from_millis(wait_ms));
                    }
                }
            }
            Err((err, status)) => {
                let fail_obs = if observe_on_failure && (mutated || submission_attempted) {
                    fail_observe_window_opt(backend, &target, batch_deadline)
                        .or(last_observation)
                } else {
                    last_observation
                };
                let mut fail = build_failure(
                    backend,
                    &target,
                    status,
                    started,
                    total_steps,
                    completed_steps,
                    idx,
                    &step.op,
                    mutated,
                    submission_attempted,
                    err,
                    fail_obs,
                );
                attach_tx_meta(
                    &mut fail,
                    tx_mutex_scope,
                    tx_mutex_name.as_deref(),
                    tx_abandoned_recovered,
                    uses_session_global_input,
                );
                return Ok(fail);
            }
        }
    }

    let mut out = json!({
        "backend": backend.backend_kind(),
        "op": "guarded_batch",
        "completed": true,
        "status": "completed",
        "atomic": false,
        "operator_input_blocking": false,
        "mutated": mutated,
        "submission_attempted": submission_attempted,
        "target": { "hwnd": target.hwnd, "expected_pid": target.expected_pid },
        "batch_elapsed_ms": started.elapsed().as_millis() as u64,
        "total_steps": total_steps,
        "completed_count": completed_steps.len(),
        "completed_steps": completed_steps,
    });
    attach_tx_meta(
        &mut out,
        tx_mutex_scope,
        tx_mutex_name.as_deref(),
        tx_abandoned_recovered,
        uses_session_global_input,
    );
    if let Some(obs) = last_observation {
        out["observation"] = obs;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::MockInputBackend;

    fn mock_session() -> LocalOperatorSession {
        LocalOperatorSession::from_raw(
            Some("1"),
            None,
            None,
            Some("100"),
            Some("4242"),
            Some("2000"),
            None,
            1000,
        )
    }

    #[test]
    fn guarded_batch_rejects_bad_op_and_bounds() {
        let mut backend = MockInputBackend::new(false, None);
        let bad_op = json!({
            "target": { "hwnd": 100, "expected_pid": 4242 },
            "steps": [{ "op": "not_a_real_op" }]
        });
        assert!(handle_guarded_batch(&mut backend, &mock_session, &bad_op).is_err());

        let bad_delay = json!({
            "target": { "hwnd": 100, "expected_pid": 4242 },
            "steps": [{ "op": "assert_window", "delay_ms": 99_999 }]
        });
        assert!(handle_guarded_batch(&mut backend, &mock_session, &bad_delay).is_err());
    }

    #[test]
    fn guarded_batch_excludes_stop_steer_cancel_by_default() {
        let excl: Vec<String> = DEFAULT_EXCLUDE_NAMES.iter().map(|s| s.to_string()).collect();
        assert!(name_is_excluded("Stop", &excl));
        assert!(name_is_excluded("  steer ", &excl));
        assert!(name_is_excluded("CANCEL", &excl));
        assert!(!name_is_excluded("Send", &excl));
        assert!(!name_is_excluded("Queue", &excl));
        assert!(name_is_excluded("Stop generating", &excl));
        assert!(name_is_excluded("Stop (Esc)", &excl));
        assert!(name_is_excluded("Cancel request", &excl));
        assert!(name_is_excluded("Steer: now", &excl));
        assert!(!name_is_excluded("Stopgap", &excl));
        assert!(name_is_allowed("Send", Some(&["Send".to_string(), "Queue".to_string()])));
        assert!(!name_is_allowed("Stop", Some(&["Send".to_string(), "Queue".to_string()])));
        assert!(!name_is_allowed("Send now", Some(&["Send".to_string()])));
    }

    #[test]
    fn guarded_batch_invoke_requires_name_or_allowed_names() {
        let mut backend = MockInputBackend::new(false, None);
        let req = json!({
            "target": { "hwnd": 100, "expected_pid": 4242 },
            "steps": [{ "op": "uia_invoke_guarded", "selector": { "role": "Button" } }]
        });
        let res = handle_guarded_batch(&mut backend, &mock_session, &req);
        assert!(res.is_err() || res.unwrap().get("status").and_then(Value::as_str) != Some("completed"));
    }

    #[test]
    fn tx_mutex_scope_defaults_session_and_detects_global_ops() {
        assert_eq!(TxMutexScope::parse(&json!({})).unwrap(), TxMutexScope::Session);
        assert_eq!(
            TxMutexScope::parse(&json!({ "tx_mutex_scope": "session" })).unwrap(),
            TxMutexScope::Session
        );
        assert_eq!(
            TxMutexScope::parse(&json!({ "tx_mutex_scope": "target" })).unwrap(),
            TxMutexScope::Target
        );
        assert!(TxMutexScope::parse(&json!({ "tx_mutex_scope": "bogus" })).is_err());

        let t1 = TargetWindowSpec { hwnd: 100, expected_pid: 4242, expected_title: None, expected_class: None, expected_bounds_px: None };
        let t2 = TargetWindowSpec { hwnd: 200, expected_pid: 5353, expected_title: None, expected_class: None, expected_bounds_px: None };
        assert_eq!(TxMutexScope::Session.mutex_name(&t1), SESSION_TX_MUTEX_NAME);
        assert_eq!(TxMutexScope::Session.mutex_name(&t2), SESSION_TX_MUTEX_NAME);
        assert_ne!(TxMutexScope::Target.mutex_name(&t1), TxMutexScope::Target.mutex_name(&t2));

        let uia_only = vec![GuardedStep { op: "assert_window".to_string(), args: Map::new(), delay_ms: 0 }];
        assert!(!batch_uses_session_global_input(&uia_only));
        for op in SESSION_GLOBAL_OPS {
            let s = vec![GuardedStep { op: (*op).to_string(), args: Map::new(), delay_ms: 0 }];
            assert!(batch_uses_session_global_input(&s), "expected global op: {op}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn tx_mutex_session_vs_target_and_abandoned() {
        let suffix = std::process::id();
        let sess_name = format!("Local\\smh_gui_tx_session_test_{suffix}");
        let g1 = tx_mutex::TxMutexGuard::acquire(&sess_name, 100).expect("acquire g1");
        assert!(!g1.abandoned_recovered);
        let (tx, rx) = std::sync::mpsc::channel();
        let s2 = sess_name.clone();
        std::thread::spawn(move || {
            tx.send(tx_mutex::TxMutexGuard::acquire(&s2, 80).err()).unwrap();
        });
        assert_eq!(rx.recv().unwrap(), Some("tx_mutex_busy"));
        drop(g1);

        let t_a = format!("Local\\smh_gui_tx_test_{suffix}_100_1");
        let t_b = format!("Local\\smh_gui_tx_test_{suffix}_200_2");
        let ga = tx_mutex::TxMutexGuard::acquire(&t_a, 100).expect("acquire ga");
        let (tx2, rx2) = std::sync::mpsc::channel();
        let tb_clone = t_b.clone();
        std::thread::spawn(move || {
            let gb = tx_mutex::TxMutexGuard::acquire(&tb_clone, 80);
            tx2.send(gb.is_ok()).unwrap();
        });
        assert!(rx2.recv().unwrap());
        drop(ga);

        let ab_name = format!("Local\\smh_gui_tx_ab_test_{suffix}");
        let ab_clone = ab_name.clone();
        std::thread::spawn(move || {
            use std::ffi::OsStr;
            use std::os::windows::ffi::OsStrExt;
            extern "system" {
                fn CreateMutexW(attrs: *const core::ffi::c_void, initial_owner: i32, name: *const u16) -> *mut core::ffi::c_void;
            }
            let wide: Vec<u16> = OsStr::new(&ab_clone).encode_wide().chain(Some(0)).collect();
            let _h = unsafe { CreateMutexW(std::ptr::null(), 1, wide.as_ptr()) };
        })
        .join()
        .unwrap();
        let recovered = tx_mutex::TxMutexGuard::acquire(&ab_name, 100).expect("acquire abandoned");
        assert!(recovered.abandoned_recovered);
    }

    #[test]
    fn tx_mutex_target_scope_rejected_for_global_ops() {
        let mut backend = MockInputBackend::new(false, None);
        for op in SESSION_GLOBAL_OPS {
            let req = json!({
                "target": { "hwnd": 1001, "expected_pid": 4242 },
                "use_tx_mutex": true,
                "tx_mutex_scope": "target",
                "steps": [{ "op": op }]
            });
            let err = handle_guarded_batch(&mut backend, &mock_session, &req).unwrap_err();
            assert!(err.contains("not permitted for session-global ops"), "unexpected err for {op}: {err}");
        }
    }

    #[test]
    fn clipboard_seq_zero_sentinel_maps_to_none() {
        assert_eq!(clipboard_seq::normalize(0), None);
        assert_eq!(clipboard_seq::normalize(1), Some(1));
        assert_eq!(clipboard_seq::normalize(u32::MAX), Some(u32::MAX));
    }

    #[test]
    fn guarded_batch_failure_attaches_tx_mutex_meta() {
        let mut backend = MockInputBackend::new(false, None);
        let sess = || {
            LocalOperatorSession::from_raw(
                Some("1"),
                None,
                None,
                Some("1001"),
                Some("4242"),
                Some("2000"),
                None,
                1000,
            )
        };
        let req = json!({
            "target": { "hwnd": 1001, "expected_pid": 4242 },
            "target_title_exact": "Wrong Title",
            "use_tx_mutex": true,
            "tx_mutex_scope": "target",
            "steps": [{ "op": "assert_window" }]
        });
        let res = handle_guarded_batch(&mut backend, &sess, &req).unwrap();
        assert_eq!(res["status"], "session_denied");
        assert_eq!(res["mutated"], false);
        assert_eq!(res["tx_mutex_scope"], "target");
        assert_eq!(res["tx_mutex_acquired"], true);
        assert_eq!(res["tx_mutex_name"], "Local\\smh_gui_tx_1001_4242");
        assert_eq!(res["uses_session_global_input"], false);

        // When use_tx_mutex is omitted (false), early session_denied reports the
        // resolved scope truthfully without claiming a mutex was acquired.
        let req_no_mutex = json!({
            "target": { "hwnd": 1001, "expected_pid": 4242 },
            "target_title_exact": "Definitely Wrong Title",
            "steps": [{ "op": "assert_window" }]
        });
        let res_no_mutex = handle_guarded_batch(&mut backend, &sess, &req_no_mutex).unwrap();
        assert_eq!(res_no_mutex["status"], "session_denied");
        assert_eq!(res_no_mutex["mutated"], false);
        assert_eq!(res_no_mutex["tx_mutex_scope"], "session");
        assert_eq!(res_no_mutex["tx_mutex_acquired"], false);
        assert!(res_no_mutex.get("tx_mutex_name").is_none());
        assert_eq!(res_no_mutex["uses_session_global_input"], false);
    }

    #[test]
    fn bounded_fail_observe_timeout_respects_remaining_budget() {
        assert_eq!(bounded_fail_observe_timeout(0), None);
        assert_eq!(bounded_fail_observe_timeout(1), Some(1));
        assert_eq!(bounded_fail_observe_timeout(250), Some(250));
        assert_eq!(bounded_fail_observe_timeout(1_500), Some(1_500));
        assert_eq!(bounded_fail_observe_timeout(10_000), Some(1_500));
        let expired = Instant::now() - Duration::from_millis(1);
        assert_eq!(fail_observe_timeout_ms(expired), None);
    }

    #[test]
    fn fail_observation_skips_expired_budget_and_keeps_prior_observation() {
        let backend = MockInputBackend::new(false, None);
        let target = TargetWindowSpec {
            hwnd: 1001,
            expected_pid: 4242,
            expected_title: None,
            expected_class: None,
            expected_bounds_px: None,
        };
        let expired = Instant::now() - Duration::from_millis(5);
        let prior = Some(json!({"status": "ok", "source": "prior_step"}));
        let fresh = fail_observe_window_opt(&backend, &target, expired);
        assert!(fresh.is_none());
        assert_eq!(fresh.or(prior.clone()), prior);
    }

    #[test]
    fn remaining_ms_errors_on_expired_deadline() {
        let past = Instant::now() - Duration::from_millis(1);
        assert!(remaining_ms(past).is_err());
    }
}
