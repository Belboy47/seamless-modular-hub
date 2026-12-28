//! SMH external stdio JSON-RPC plugin: `windows_gui_input`
//!
//! Default-disabled, operator-consented interactive mouse/keyboard input plugin.
//! Strictly separated from `windows_gui_read`. Never logs typed text.

mod backend;
mod guarded_batch;
mod mock;
mod policy;
mod uia;
mod win32;

use backend::{
    evaluate_non_interference_preflight, ActiveHold, HoldTracker, InputBackend,
    NonInterferencePreflight, UiaPreflightOutcome, VerifiedTarget, MAX_PREFLIGHT_IDLE_MS,
};
use policy::{
    check_blocked_shortcut, interpolate_drag_points, parse_key, resolve_desktop_point,
    resolve_drag_step_delay_ms, resolve_target_point, resolve_type_text_delay_ms,
    validate_clipboard_text, validate_scroll_deltas, validate_unicode_text, LocalOperatorSession,
    ModifierKey, MouseButton, SessionScope, TargetWindowSpec, DEFAULT_NATIVE_DRAG_STEP_DELAY_MS,
    DEFAULT_NATIVE_TYPE_DELAY_MS, MAX_BATCH_STEPS, MAX_BATCH_STEP_DELAY_MS, MAX_CLICKS, MAX_CLIPBOARD_BYTES, MAX_DELAY_MS, MAX_DRAG_POINTS,
    MAX_DRAG_STEPS, MAX_EVENTS_PER_OP, MAX_HOLD_MS, MAX_KEY_REPEAT, MAX_MODIFIERS,
    MAX_NATIVE_SESSION_SECS, MAX_OP_DURATION_MS, MAX_SCROLL_DELTA, MAX_TEXT_CHARS,
    MIN_NATIVE_TYPE_DELAY_MS,
};
use serde_json::{json, Value};
use std::env;
use std::io::{self, BufRead, Write};
use std::thread;
use std::time::{Duration, Instant};

fn parse_optional_target(args: &Value) -> Result<Option<TargetWindowSpec>, String> {
    let Some(target_val) = args.get("target") else {
        return Ok(None);
    };
    if target_val.is_null() {
        return Ok(None);
    }
    let spec: TargetWindowSpec = serde_json::from_value(target_val.clone())
        .map_err(|e| format!("invalid 'target' object: {e}"))?;
    if spec.hwnd == 0 || spec.expected_pid == 0 {
        return Err("target.hwnd and target.expected_pid must be non-zero".to_string());
    }
    Ok(Some(spec))
}

fn check_deadline(started: Instant) -> Result<(), String> {
    if started.elapsed() > Duration::from_millis(MAX_OP_DURATION_MS) {
        return Err(format!(
            "input operation exceeded maximum duration ({MAX_OP_DURATION_MS} ms)"
        ));
    }
    Ok(())
}

fn recheck_live(
    session_loader: &dyn Fn() -> LocalOperatorSession,
    backend: &dyn InputBackend,
    target: &TargetWindowSpec,
    started: Instant,
) -> Result<VerifiedTarget, String> {
    check_deadline(started)?;
    let session = session_loader();
    let require_native_session = !backend.is_mock() || session.native_execution_allowed;
    session.check_authorized_for_target(target, require_native_session)?;
    backend.verify_session_and_target(target)
}

fn recheck_live_pointer(
    session_loader: &dyn Fn() -> LocalOperatorSession,
    backend: &dyn InputBackend,
    target: Option<&TargetWindowSpec>,
    started: Instant,
) -> Result<Option<VerifiedTarget>, String> {
    if let Some(t) = target {
        return recheck_live(session_loader, backend, t, started).map(Some);
    }
    check_deadline(started)?;
    let session = session_loader();
    let require_native_session = !backend.is_mock() || session.native_execution_allowed;
    session.check_authorized_for_desktop(require_native_session)?;
    backend.verify_desktop_session()?;
    Ok(None)
}

fn recheck_live_keyboard(
    session_loader: &dyn Fn() -> LocalOperatorSession,
    backend: &dyn InputBackend,
    target: Option<&TargetWindowSpec>,
    started: Instant,
) -> Result<Option<VerifiedTarget>, String> {
    if let Some(t) = target {
        return recheck_live(session_loader, backend, t, started).map(Some);
    }
    check_deadline(started)?;
    let session = session_loader();
    let require_native_session = !backend.is_mock() || session.native_execution_allowed;
    session.check_authorized_for_desktop(require_native_session)?;
    backend.verify_desktop_foreground()
}

fn handle_op(
    backend: &mut dyn InputBackend,
    session_loader: &dyn Fn() -> LocalOperatorSession,
    op: &str,
    args: &Value,
) -> Result<Value, String> {
    match op {
        "init" => Ok(json!({ "initialized": true, "backend": backend.backend_kind() })),
        "health" => Ok(json!({
            "status": "healthy",
            "detail": format!("windows_gui_input ready (backend={}, native_gated={})", backend.backend_kind(), backend.is_native_gated())
        })),
        "shutdown" => Ok(json!({ "shutdown": true })),
        "session_status" => {
            let session = session_loader();
            let native_check = session.validate_native_session_controls();
            let bounds = json!({
                "max_text_chars": MAX_TEXT_CHARS,
                "max_key_repeat": MAX_KEY_REPEAT,
                "max_clicks": MAX_CLICKS,
                "max_hold_ms": MAX_HOLD_MS,
                "max_delay_ms": MAX_DELAY_MS,
                "default_native_type_delay_ms": DEFAULT_NATIVE_TYPE_DELAY_MS,
                "min_native_type_delay_ms": MIN_NATIVE_TYPE_DELAY_MS,
                "max_op_duration_ms": MAX_OP_DURATION_MS,
                "max_scroll_delta": MAX_SCROLL_DELTA,
                "max_events_per_op": MAX_EVENTS_PER_OP,
                "max_drag_points": MAX_DRAG_POINTS,
                "max_drag_steps": MAX_DRAG_STEPS,
                "default_native_drag_step_delay_ms": DEFAULT_NATIVE_DRAG_STEP_DELAY_MS,
                "max_modifiers": MAX_MODIFIERS,
                "max_native_session_secs": MAX_NATIVE_SESSION_SECS,
                "max_clipboard_bytes": MAX_CLIPBOARD_BYTES,
                "max_batch_steps": MAX_BATCH_STEPS,
                "max_batch_step_delay_ms": MAX_BATCH_STEP_DELAY_MS,
                "max_preflight_idle_ms": MAX_PREFLIGHT_IDLE_MS
            });
            Ok(json!({
                "backend": backend.backend_kind(),
                "scope": session.scope.as_str(),
                "virtual_desktop_bounds_px": backend.virtual_desktop_bounds().ok(),
                "foreground_and_idle": backend.session_activity_status(),
                "native_gated": backend.is_native_gated(),
                "native_execution_allowed": session.native_execution_allowed,
                "native_session_valid": native_check.is_ok(),
                "native_session_error": native_check.err(),
                "consent_granted": session.consent_granted,
                "stop_engaged": session.stop_engaged,
                "stop_file_configured": session.stop_file_path.is_some(),
                "stop_file_usable": session.stop_file_usable,
                "lifetime_mode": session.lifetime_mode.as_str(),
                "expires_at": session.expires_at,
                "expires_file_configured": session.expires_file_path.is_some(),
                "owner_file_configured": session.owner_file_path.is_some(),
                "owner_pid": session.owner_identity.as_ref().map(|o| o.pid),
                "owner_alive": session.owner_alive(),
                "owner_liveness": session.owner_liveness,
                "remaining_secs": session.remaining_secs(),
                "allowed_hwnd": session.allowed_hwnd,
                "allowed_pid": session.allowed_pid,
                "config_errors": session.config_errors,
                "bounds": bounds
            }))
        }
        "focus_window" => handle_focus_window(backend, session_loader, args),
        "mouse_move" => handle_mouse_move(backend, session_loader, args),
        "mouse_click" => handle_mouse_click(backend, session_loader, args),
        "mouse_drag" => handle_mouse_drag(backend, session_loader, args),
        "mouse_scroll" => handle_mouse_scroll(backend, session_loader, args),
        "key_press" => handle_key_press(backend, session_loader, args),
        "type_text" => handle_type_text(backend, session_loader, args),
        "set_clipboard_text" => handle_set_clipboard_text(backend, session_loader, args),
        "get_clipboard_text" => handle_get_clipboard_text(backend, session_loader, args),
        "input_batch" => handle_input_batch(backend, session_loader, args),
        "guarded_batch" => guarded_batch::handle_guarded_batch(backend, session_loader, args),
        "uia_set_value" => handle_uia_set_value(backend, session_loader, args),
        "uia_invoke" => handle_uia_invoke(backend, session_loader, args),
        "uia_toggle" => handle_uia_toggle(backend, session_loader, args),
        "uia_select" => handle_uia_select(backend, session_loader, args),
        "uia_expand_collapse" => handle_uia_expand_collapse(backend, session_loader, args),
        "uia_scroll" => handle_uia_scroll(backend, session_loader, args),
        "uia_scroll_into_view" => handle_uia_scroll_into_view(backend, session_loader, args),
        "uia_set_range_value" => handle_uia_set_range_value(backend, session_loader, args),
        "uia_realize_item" => handle_uia_realize_item(backend, session_loader, args),
        other => Err(format!("unsupported operation: {other}")),
    }
}

type ResolvedPoint = (i32, i32, Option<(i32, i32)>);

fn parse_point_args(
    args: &Value,
    verified: Option<&VerifiedTarget>,
    backend: &dyn InputBackend,
) -> Result<ResolvedPoint, String> {
    let x = args
        .get("x")
        .and_then(Value::as_i64)
        .and_then(|v| i32::try_from(v).ok())
        .ok_or_else(|| "missing or invalid integer 'x'".to_string())?;
    let y = args
        .get("y")
        .and_then(Value::as_i64)
        .and_then(|v| i32::try_from(v).ok())
        .ok_or_else(|| "missing or invalid integer 'y'".to_string())?;
    if let Some(v) = verified {
        let mode = args
            .get("coordinate_mode")
            .and_then(Value::as_str)
            .unwrap_or("window_relative");
        let (abs_x, abs_y, rel_x, rel_y) = resolve_target_point(&v.bounds_px, mode, x, y)?;
        Ok((abs_x, abs_y, Some((rel_x, rel_y))))
    } else {
        let mode = args
            .get("coordinate_mode")
            .and_then(Value::as_str)
            .unwrap_or("screen_physical");
        let virtual_bounds = backend.virtual_desktop_bounds()?;
        let (abs_x, abs_y) = resolve_desktop_point(&virtual_bounds, mode, x, y)?;
        Ok((abs_x, abs_y, None))
    }
}

fn handle_focus_window(
    backend: &mut dyn InputBackend,
    session_loader: &dyn Fn() -> LocalOperatorSession,
    args: &Value,
) -> Result<Value, String> {
    let started = Instant::now();
    check_deadline(started)?;
    let hwnd = args
        .get("hwnd")
        .and_then(Value::as_u64)
        .filter(|&h| h > 0)
        .ok_or_else(|| "focus_window requires positive integer 'hwnd'".to_string())?;
    let expected_pid = match args.get("expected_pid") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let pid = v
                .as_u64()
                .and_then(|p| u32::try_from(p).ok())
                .filter(|&p| p > 0)
                .ok_or_else(|| "focus_window 'expected_pid' must be a positive integer".to_string())?;
            Some(pid)
        }
    };
    let restore_if_minimized = args
        .get("restore_if_minimized")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    let session = session_loader();
    let require_native_session = !backend.is_mock() || session.native_execution_allowed;
    let effective_expected_pid = match session.scope {
        SessionScope::Desktop => {
            session.check_authorized_for_desktop(require_native_session)?;
            expected_pid
        }
        SessionScope::Window => {
            if let Some(allowed_hwnd) = session.allowed_hwnd {
                if hwnd != allowed_hwnd {
                    return Err(format!(
                        "target hwnd {hwnd} is not permitted by local operator window fence (allowed_hwnd={allowed_hwnd})"
                    ));
                }
            }
            if let (Some(allowed_pid), Some(req_pid)) = (session.allowed_pid, expected_pid) {
                if req_pid != allowed_pid {
                    return Err(format!(
                        "target pid {req_pid} is not permitted by local operator process fence (allowed_pid={allowed_pid})"
                    ));
                }
            }
            let check_pid = expected_pid.or(session.allowed_pid).unwrap_or(1);
            let spec = TargetWindowSpec {
                hwnd,
                expected_pid: check_pid,
                expected_title: None,
                expected_class: None,
                expected_bounds_px: None,
            };
            session.check_authorized_for_target(&spec, require_native_session)?;
            session.allowed_pid.or(expected_pid)
        }
    };

    let focused = backend.focus_window(hwnd, effective_expected_pid, restore_if_minimized)?;
    Ok(json!({
        "backend": backend.backend_kind(),
        "op": "focus_window",
        "scope": session.scope.as_str(),
        "hwnd": focused.target.hwnd,
        "pid": focused.target.pid,
        "title": focused.target.title,
        "class_name": focused.target.class_name,
        "bounds_px": focused.target.bounds_px,
        "foreground_before_hwnd": focused.foreground_before_hwnd,
        "foreground_after_hwnd": focused.foreground_after_hwnd,
        "set_foreground_returned": focused.set_foreground_returned,
        "foreground_verified": focused.foreground_verified
    }))
}

fn handle_mouse_move(
    backend: &mut dyn InputBackend,
    session_loader: &dyn Fn() -> LocalOperatorSession,
    args: &Value,
) -> Result<Value, String> {
    let started = Instant::now();
    let target = parse_optional_target(args)?;
    let verified = recheck_live_pointer(session_loader, backend, target.as_ref(), started)?;
    let (abs_x, abs_y, rel_opt) = parse_point_args(args, verified.as_ref(), backend)?;
    backend.send_mouse_move(abs_x, abs_y)?;
    Ok(json!({
        "backend": backend.backend_kind(),
        "op": "mouse_move",
        "hwnd": verified.as_ref().map(|v| v.hwnd),
        "pid": verified.as_ref().map(|v| v.pid),
        "coordinate_space": "physical_pixels",
        "screen_px": { "x": abs_x, "y": abs_y },
        "window_relative_px": rel_opt.map(|(rx, ry)| json!({ "x": rx, "y": ry })),
        "events_dispatched": 1
    }))
}

fn handle_mouse_click(
    backend: &mut dyn InputBackend,
    session_loader: &dyn Fn() -> LocalOperatorSession,
    args: &Value,
) -> Result<Value, String> {
    let started = Instant::now();
    let target = parse_optional_target(args)?;
    let button = MouseButton::parse(args.get("button").and_then(Value::as_str).unwrap_or("left"))?;
    let clicks_raw = args.get("clicks").and_then(Value::as_u64).unwrap_or(1);
    if clicks_raw == 0 || clicks_raw > MAX_CLICKS as u64 {
        return Err(format!("clicks must be between 1 and {MAX_CLICKS}"));
    }
    let clicks = clicks_raw as u32;
    let hold_ms = args.get("hold_ms").and_then(Value::as_u64).unwrap_or(0);
    if hold_ms > MAX_HOLD_MS {
        return Err(format!("hold_ms must be <= {MAX_HOLD_MS}"));
    }

    let verified = recheck_live_pointer(session_loader, backend, target.as_ref(), started)?;
    let (abs_x, abs_y, rel_opt) = parse_point_args(args, verified.as_ref(), backend)?;

    let mut holds = HoldTracker::new();
    let mut events = 0usize;
    let run_res: Result<(), String> = (|| {
        backend.send_mouse_move(abs_x, abs_y)?;
        events += 1;
        for _ in 0..clicks {
            recheck_live_pointer(session_loader, backend, target.as_ref(), started)?;
            if let (Some(t), Some(v)) = (target.as_ref(), verified.as_ref()) {
                backend.verify_pointer_recipient(t, abs_x, abs_y, &v.bounds_px)?;
            } else {
                backend.verify_desktop_pointer_point(abs_x, abs_y)?;
            }
            backend.send_mouse_button(button, true)?;
            holds.push(ActiveHold::MouseButton(button));
            events += 1;
            if hold_ms > 0 {
                thread::sleep(Duration::from_millis(hold_ms));
            }
            recheck_live_pointer(session_loader, backend, target.as_ref(), started)?;
            if let (Some(t), Some(v)) = (target.as_ref(), verified.as_ref()) {
                backend.verify_pointer_recipient(t, abs_x, abs_y, &v.bounds_px)?;
            } else {
                backend.verify_desktop_pointer_point(abs_x, abs_y)?;
            }
            backend.send_mouse_button(button, false)?;
            holds.remove_last(ActiveHold::MouseButton(button));
            events += 1;
        }
        Ok(())
    })();

    if let Err(err) = run_res {
        let released = holds.release_all(backend);
        return Err(format!("{err} (released_holds={released})"));
    }

    Ok(json!({
        "backend": backend.backend_kind(),
        "op": "mouse_click",
        "hwnd": verified.as_ref().map(|v| v.hwnd),
        "pid": verified.as_ref().map(|v| v.pid),
        "coordinate_space": "physical_pixels",
        "screen_px": { "x": abs_x, "y": abs_y },
        "window_relative_px": rel_opt.map(|(rx, ry)| json!({ "x": rx, "y": ry })),
        "clicks": clicks,
        "events_dispatched": events
    }))
}

fn parse_drag_raw_points(args: &Value) -> Result<Vec<(i32, i32)>, String> {
    if let Some(points_val) = args.get("points") {
        if args.get("from_x").is_some()
            || args.get("from_y").is_some()
            || args.get("to_x").is_some()
            || args.get("to_y").is_some()
        {
            return Err(
                "mouse_drag accepts either 'points' or 'from_x/from_y/to_x/to_y', not both"
                    .to_string(),
            );
        }
        let Some(items) = points_val.as_array() else {
            return Err("mouse_drag 'points' must be an array of {x, y} objects".to_string());
        };
        if items.len() < 2 {
            return Err("mouse_drag 'points' requires at least 2 points".to_string());
        }
        if items.len() > MAX_DRAG_POINTS {
            return Err(format!(
                "mouse_drag 'points' length ({}) exceeds maximum allowed ({MAX_DRAG_POINTS})",
                items.len()
            ));
        }
        let mut pts = Vec::with_capacity(items.len());
        for (idx, item) in items.iter().enumerate() {
            let x = item
                .get("x")
                .and_then(Value::as_i64)
                .and_then(|v| i32::try_from(v).ok())
                .ok_or_else(|| format!("mouse_drag points[{idx}] missing or invalid integer 'x'"))?;
            let y = item
                .get("y")
                .and_then(Value::as_i64)
                .and_then(|v| i32::try_from(v).ok())
                .ok_or_else(|| format!("mouse_drag points[{idx}] missing or invalid integer 'y'"))?;
            pts.push((x, y));
        }
        return Ok(pts);
    }

    let from_x = args
        .get("from_x")
        .and_then(Value::as_i64)
        .and_then(|v| i32::try_from(v).ok())
        .ok_or_else(|| {
            "mouse_drag requires either 'points' array or integer 'from_x', 'from_y', 'to_x', 'to_y'"
                .to_string()
        })?;
    let from_y = args
        .get("from_y")
        .and_then(Value::as_i64)
        .and_then(|v| i32::try_from(v).ok())
        .ok_or_else(|| "missing or invalid integer 'from_y'".to_string())?;
    let to_x = args
        .get("to_x")
        .and_then(Value::as_i64)
        .and_then(|v| i32::try_from(v).ok())
        .ok_or_else(|| "missing or invalid integer 'to_x'".to_string())?;
    let to_y = args
        .get("to_y")
        .and_then(Value::as_i64)
        .and_then(|v| i32::try_from(v).ok())
        .ok_or_else(|| "missing or invalid integer 'to_y'".to_string())?;
    let steps = match args.get("steps") {
        None | Some(Value::Null) => 8usize,
        Some(v) => v
            .as_u64()
            .and_then(|s| usize::try_from(s).ok())
            .ok_or_else(|| "invalid positive integer 'steps'".to_string())?,
    };
    interpolate_drag_points(from_x, from_y, to_x, to_y, steps)
}

fn handle_mouse_drag(
    backend: &mut dyn InputBackend,
    session_loader: &dyn Fn() -> LocalOperatorSession,
    args: &Value,
) -> Result<Value, String> {
    let started = Instant::now();
    let target = parse_optional_target(args)?;
    let button = MouseButton::parse(args.get("button").and_then(Value::as_str).unwrap_or("left"))?;
    let hold_ms = args.get("hold_ms").and_then(Value::as_u64).unwrap_or(0);
    if hold_ms > MAX_HOLD_MS {
        return Err(format!("hold_ms must be <= {MAX_HOLD_MS}"));
    }
    let requested_step_delay_ms = match args.get("step_delay_ms") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_u64()
                .ok_or_else(|| "invalid non-negative integer 'step_delay_ms'".to_string())?,
        ),
    };
    let step_delay_ms = resolve_drag_step_delay_ms(requested_step_delay_ms, backend.is_mock())?;

    let raw_points = parse_drag_raw_points(args)?;
    let total_events = raw_points.len().saturating_add(2);
    if total_events > MAX_EVENTS_PER_OP {
        return Err(format!(
            "mouse_drag exceeds maximum event budget ({MAX_EVENTS_PER_OP})"
        ));
    }
    let estimated_duration_ms = hold_ms
        .saturating_mul(2)
        .saturating_add(step_delay_ms.saturating_mul(raw_points.len().saturating_sub(1) as u64));
    if estimated_duration_ms > MAX_OP_DURATION_MS {
        return Err(format!(
            "mouse_drag estimated duration ({estimated_duration_ms} ms) exceeds maximum ({MAX_OP_DURATION_MS} ms)"
        ));
    }

    let verified = recheck_live_pointer(session_loader, backend, target.as_ref(), started)?;
    let mut abs_points = Vec::with_capacity(raw_points.len());
    if let Some(v) = verified.as_ref() {
        let mode = args
            .get("coordinate_mode")
            .and_then(Value::as_str)
            .unwrap_or("window_relative");
        for &(x, y) in &raw_points {
            let (ax, ay, _, _) = resolve_target_point(&v.bounds_px, mode, x, y)?;
            abs_points.push((ax, ay));
        }
    } else {
        let mode = args
            .get("coordinate_mode")
            .and_then(Value::as_str)
            .unwrap_or("screen_physical");
        let virtual_bounds = backend.virtual_desktop_bounds()?;
        for &(x, y) in &raw_points {
            let (ax, ay) = resolve_desktop_point(&virtual_bounds, mode, x, y)?;
            abs_points.push((ax, ay));
        }
    }

    let start_pt = abs_points[0];
    let end_pt = *abs_points.last().unwrap();
    let mut holds = HoldTracker::new();
    let mut events = 0usize;

    let run_res: Result<(), String> = (|| {
        backend.send_mouse_move(start_pt.0, start_pt.1)?;
        events += 1;
        recheck_live_pointer(session_loader, backend, target.as_ref(), started)?;
        if let (Some(t), Some(v)) = (target.as_ref(), verified.as_ref()) {
            backend.verify_pointer_recipient(t, start_pt.0, start_pt.1, &v.bounds_px)?;
        } else {
            backend.verify_desktop_pointer_point(start_pt.0, start_pt.1)?;
        }
        backend.send_mouse_button(button, true)?;
        holds.push(ActiveHold::MouseButton(button));
        events += 1;
        if hold_ms > 0 {
            thread::sleep(Duration::from_millis(hold_ms));
        }
        for &(px, py) in &abs_points[1..] {
            recheck_live_pointer(session_loader, backend, target.as_ref(), started)?;
            backend.send_mouse_move(px, py)?;
            events += 1;
            if step_delay_ms > 0 {
                thread::sleep(Duration::from_millis(step_delay_ms));
            }
        }
        if hold_ms > 0 {
            thread::sleep(Duration::from_millis(hold_ms));
        }
        recheck_live_pointer(session_loader, backend, target.as_ref(), started)?;
        if let (Some(t), Some(v)) = (target.as_ref(), verified.as_ref()) {
            backend.verify_pointer_recipient(t, end_pt.0, end_pt.1, &v.bounds_px)?;
        } else {
            backend.verify_desktop_pointer_point(end_pt.0, end_pt.1)?;
        }
        backend.send_mouse_button(button, false)?;
        holds.remove_last(ActiveHold::MouseButton(button));
        events += 1;
        Ok(())
    })();

    if let Err(err) = run_res {
        let released = holds.release_all(backend);
        return Err(format!("{err} (released_holds={released})"));
    }

    Ok(json!({
        "backend": backend.backend_kind(),
        "op": "mouse_drag",
        "hwnd": verified.as_ref().map(|v| v.hwnd),
        "pid": verified.as_ref().map(|v| v.pid),
        "coordinate_space": "physical_pixels",
        "start_px": { "x": start_pt.0, "y": start_pt.1 },
        "end_px": { "x": end_pt.0, "y": end_pt.1 },
        "points_count": abs_points.len(),
        "step_delay_ms": step_delay_ms,
        "events_dispatched": events
    }))
}

fn handle_mouse_scroll(
    backend: &mut dyn InputBackend,
    session_loader: &dyn Fn() -> LocalOperatorSession,
    args: &Value,
) -> Result<Value, String> {
    let started = Instant::now();
    let target = parse_optional_target(args)?;
    let delta_x_raw = args.get("delta_x").and_then(Value::as_i64).unwrap_or(0);
    let delta_y_raw = args.get("delta_y").and_then(Value::as_i64).unwrap_or(0);
    let (delta_x, delta_y) = validate_scroll_deltas(delta_x_raw, delta_y_raw)?;
    let verified = recheck_live_pointer(session_loader, backend, target.as_ref(), started)?;
    let (abs_x, abs_y, rel_opt) = parse_point_args(args, verified.as_ref(), backend)?;
    backend.send_mouse_move(abs_x, abs_y)?;
    recheck_live_pointer(session_loader, backend, target.as_ref(), started)?;
    if let (Some(t), Some(v)) = (target.as_ref(), verified.as_ref()) {
        backend.verify_pointer_recipient(t, abs_x, abs_y, &v.bounds_px)?;
    } else {
        backend.verify_desktop_pointer_point(abs_x, abs_y)?;
    }
    backend.send_mouse_scroll(delta_x, delta_y)?;
    Ok(json!({
        "backend": backend.backend_kind(),
        "op": "mouse_scroll",
        "hwnd": verified.as_ref().map(|v| v.hwnd),
        "pid": verified.as_ref().map(|v| v.pid),
        "coordinate_space": "physical_pixels",
        "screen_px": { "x": abs_x, "y": abs_y },
        "window_relative_px": rel_opt.map(|(rx, ry)| json!({ "x": rx, "y": ry })),
        "delta_x": delta_x,
        "delta_y": delta_y,
        "events_dispatched": 2
    }))
}

fn handle_key_press(
    backend: &mut dyn InputBackend,
    session_loader: &dyn Fn() -> LocalOperatorSession,
    args: &Value,
) -> Result<Value, String> {
    let started = Instant::now();
    let target = parse_optional_target(args)?;
    let key_raw = args
        .get("key")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing required string 'key'".to_string())?;
    let key = parse_key(key_raw)?;

    let mut modifiers = Vec::new();
    if let Some(mod_arr) = args.get("modifiers") {
        let Some(items) = mod_arr.as_array() else {
            return Err("modifiers must be an array of strings".to_string());
        };
        if items.len() > MAX_MODIFIERS {
            return Err(format!("at most {MAX_MODIFIERS} modifiers are allowed"));
        }
        for item in items {
            let s = item
                .as_str()
                .ok_or_else(|| "modifier entries must be strings".to_string())?;
            let m = ModifierKey::parse(s)?;
            if !modifiers.contains(&m) {
                modifiers.push(m);
            }
        }
    }
    let session_scope = session_loader().scope;
    check_blocked_shortcut(key, &modifiers, session_scope)?;

    let repeat_raw = args.get("repeat").and_then(Value::as_u64).unwrap_or(1);
    if repeat_raw == 0 || repeat_raw > MAX_KEY_REPEAT as u64 {
        return Err(format!("repeat must be between 1 and {MAX_KEY_REPEAT}"));
    }
    let repeat = repeat_raw as u32;
    let hold_ms = args.get("hold_ms").and_then(Value::as_u64).unwrap_or(0);
    if hold_ms > MAX_HOLD_MS {
        return Err(format!("hold_ms must be <= {MAX_HOLD_MS}"));
    }
    let estimated_events = (modifiers.len() * 2) + (repeat as usize * 2);
    if estimated_events > MAX_EVENTS_PER_OP {
        return Err(format!(
            "key_press exceeds maximum event budget ({MAX_EVENTS_PER_OP})"
        ));
    }

    let verified = recheck_live_keyboard(session_loader, backend, target.as_ref(), started)?;
    let mut holds = HoldTracker::new();
    let mut events = 0usize;

    let run_res: Result<(), String> = (|| {
        for &m in &modifiers {
            recheck_live_keyboard(session_loader, backend, target.as_ref(), started)?;
            let vk = m.vk_code();
            backend.send_key(vk, true)?;
            holds.push(ActiveHold::VirtualKey(vk));
            events += 1;
        }
        for _ in 0..repeat {
            recheck_live_keyboard(session_loader, backend, target.as_ref(), started)?;
            backend.send_key(key.vk, true)?;
            holds.push(ActiveHold::VirtualKey(key.vk));
            events += 1;
            if hold_ms > 0 {
                thread::sleep(Duration::from_millis(hold_ms));
            }
            recheck_live_keyboard(session_loader, backend, target.as_ref(), started)?;
            backend.send_key(key.vk, false)?;
            holds.remove_last(ActiveHold::VirtualKey(key.vk));
            events += 1;
        }
        for &m in modifiers.iter().rev() {
            let vk = m.vk_code();
            backend.send_key(vk, false)?;
            holds.remove_last(ActiveHold::VirtualKey(vk));
            events += 1;
        }
        Ok(())
    })();

    if let Err(err) = run_res {
        let released = holds.release_all(backend);
        return Err(format!("{err} (released_holds={released})"));
    }

    Ok(json!({
        "backend": backend.backend_kind(),
        "op": "key_press",
        "hwnd": verified.as_ref().map(|v| v.hwnd),
        "pid": verified.as_ref().map(|v| v.pid),
        "key_category": key.canonical,
        "modifier_count": modifiers.len(),
        "repeat": repeat,
        "events_dispatched": events
    }))
}

fn handle_type_text(
    backend: &mut dyn InputBackend,
    session_loader: &dyn Fn() -> LocalOperatorSession,
    args: &Value,
) -> Result<Value, String> {
    let started = Instant::now();
    let target = parse_optional_target(args)?;
    let text = args
        .get("text")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing required string 'text'".to_string())?;
    let chars = validate_unicode_text(text)?;
    let requested_delay_ms = match args.get("delay_ms") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_u64()
                .ok_or_else(|| "invalid non-negative integer 'delay_ms'".to_string())?,
        ),
    };
    let effective_delay_ms = resolve_type_text_delay_ms(requested_delay_ms, backend.is_mock())?;
    let estimated_duration_ms =
        effective_delay_ms.saturating_mul(chars.len().saturating_sub(1) as u64);
    if estimated_duration_ms > MAX_OP_DURATION_MS {
        return Err(format!(
            "type_text estimated duration ({estimated_duration_ms} ms) exceeds maximum ({MAX_OP_DURATION_MS} ms)"
        ));
    }
    let total_events: usize = chars
        .iter()
        .fold(0usize, |acc, c| acc.saturating_add(c.len_utf16().saturating_mul(2)));
    if total_events > MAX_EVENTS_PER_OP {
        return Err(format!(
            "type_text exceeds maximum event budget ({MAX_EVENTS_PER_OP})"
        ));
    }

    let verified = recheck_live_keyboard(session_loader, backend, target.as_ref(), started)?;
    let mut events = 0usize;

    for (idx, &ch) in chars.iter().enumerate() {
        recheck_live_keyboard(session_loader, backend, target.as_ref(), started)?;
        events += backend.send_unicode_char_tap(ch)?;
        if effective_delay_ms > 0 && idx + 1 < chars.len() {
            thread::sleep(Duration::from_millis(effective_delay_ms));
        }
    }

    // Never return or log the typed text itself; only return counts and target metadata.
    Ok(json!({
        "backend": backend.backend_kind(),
        "op": "type_text",
        "hwnd": verified.as_ref().map(|v| v.hwnd),
        "pid": verified.as_ref().map(|v| v.pid),
        "chars_typed": chars.len(),
        "delay_ms": effective_delay_ms,
        "events_dispatched": events
    }))
}

fn handle_set_clipboard_text(
    backend: &mut dyn InputBackend,
    session_loader: &dyn Fn() -> LocalOperatorSession,
    args: &Value,
) -> Result<Value, String> {
    let started = Instant::now();
    check_deadline(started)?;
    let text = args
        .get("text")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing required string 'text'".to_string())?;
    let metrics = validate_clipboard_text(text)?;

    let session = session_loader();
    let require_native_session = !backend.is_mock() || session.native_execution_allowed;
    session.check_authorized_for_desktop(require_native_session)?;
    check_deadline(started)?;

    backend.set_clipboard_text(text)?;

    // Never return or log clipboard text contents; return counts and status metadata only.
    Ok(json!({
        "backend": backend.backend_kind(),
        "op": "set_clipboard_text",
        "scope": session.scope.as_str(),
        "utf8_bytes": metrics.utf8_bytes,
        "utf16_units": metrics.utf16_units,
        "chars_count": metrics.chars_count,
        "line_count": metrics.line_count
    }))
}

fn handle_get_clipboard_text(
    backend: &mut dyn InputBackend,
    session_loader: &dyn Fn() -> LocalOperatorSession,
    _args: &Value,
) -> Result<Value, String> {
    let started = Instant::now();
    check_deadline(started)?;

    let session = session_loader();
    let require_native_session = !backend.is_mock() || session.native_execution_allowed;
    session.check_authorized_for_desktop(require_native_session)?;
    check_deadline(started)?;

    match backend.get_clipboard_text()? {
        Some(text) => {
            let metrics = validate_clipboard_text(&text)?;
            Ok(json!({
                "backend": backend.backend_kind(),
                "op": "get_clipboard_text",
                "scope": session.scope.as_str(),
                "has_text": true,
                "text": text,
                "utf8_bytes": metrics.utf8_bytes,
                "utf16_units": metrics.utf16_units,
                "chars_count": metrics.chars_count,
                "line_count": metrics.line_count
            }))
        }
        None => Ok(json!({
            "backend": backend.backend_kind(),
            "op": "get_clipboard_text",
            "scope": session.scope.as_str(),
            "has_text": false,
            "text": Value::Null,
            "utf8_bytes": 0,
            "utf16_units": 0,
            "chars_count": 0,
            "line_count": 0
        })),
    }
}

struct ValidatedBatchStep {
    op: String,
    args: serde_json::Map<String, Value>,
    delay_ms: u64,
}

fn is_submit_key_name(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "enter" | "return" | "kp_enter"
    )
}

fn is_paste_key_combo(args: &serde_json::Map<String, Value>) -> bool {
    let key = args
        .get("key")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let mods: Vec<String> = args
        .get("modifiers")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default();
    let has_ctrl = mods.iter().any(|m| m == "ctrl" || m == "control");
    let has_shift = mods.iter().any(|m| m == "shift");
    (key == "v" && has_ctrl) || ((key == "insert" || key == "ins") && has_shift)
}

fn handle_input_batch(
    backend: &mut dyn InputBackend,
    session_loader: &dyn Fn() -> LocalOperatorSession,
    args: &Value,
) -> Result<Value, String> {
    let started = Instant::now();
    check_deadline(started)?;

    let target_val = args
        .get("target")
        .filter(|v| !v.is_null())
        .ok_or_else(|| "input_batch requires explicit 'target' object with hwnd and expected_pid".to_string())?;
    let target: TargetWindowSpec = serde_json::from_value(target_val.clone())
        .map_err(|e| format!("invalid 'target' object: {e}"))?;
    if target.hwnd == 0 || target.expected_pid == 0 {
        return Err("target.hwnd and target.expected_pid must be non-zero".to_string());
    }

    let steps_raw = args
        .get("steps")
        .and_then(Value::as_array)
        .ok_or_else(|| "input_batch requires non-empty 'steps' array".to_string())?;
    if steps_raw.is_empty() || steps_raw.len() > MAX_BATCH_STEPS {
        return Err(format!(
            "input_batch 'steps' must contain between 1 and {MAX_BATCH_STEPS} entries"
        ));
    }

    let mut validated = Vec::with_capacity(steps_raw.len());
    let mut has_clipboard_or_paste = false;
    let mut has_submit_key = false;
    let mut focus_count: usize = 0;
    let mut seen_pointer_or_key = false;
    let mut paste_step_index: Option<usize> = None;

    for (idx, step_val) in steps_raw.iter().enumerate() {
        let Some(step_obj) = step_val.as_object() else {
            return Err(format!("input_batch step {idx} must be a JSON object"));
        };
        let op = step_obj
            .get("op")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("input_batch step {idx} missing required string 'op'"))?;
        if !matches!(
            op,
            "set_clipboard_text" | "focus_window" | "mouse_click" | "key_press"
        ) {
            return Err(format!(
                "input_batch step {idx} unsupported op '{op}' (allowed: set_clipboard_text, focus_window, mouse_click, key_press)"
            ));
        }

        let step_args = match step_obj.get("args") {
            None | Some(Value::Null) => serde_json::Map::new(),
            Some(Value::Object(m)) => m.clone(),
            Some(_) => {
                return Err(format!("input_batch step {idx} 'args' must be a JSON object"));
            }
        };

        let delay_ms = match step_obj.get("delay_ms") {
            None | Some(Value::Null) => 0,
            Some(v) => {
                let d = v
                    .as_u64()
                    .ok_or_else(|| format!("input_batch step {idx} 'delay_ms' must be a non-negative integer"))?;
                if d > MAX_BATCH_STEP_DELAY_MS {
                    return Err(format!(
                        "input_batch step {idx} 'delay_ms' must be <= {MAX_BATCH_STEP_DELAY_MS}"
                    ));
                }
                d
            }
        };

        match op {
            "set_clipboard_text" => {
                has_clipboard_or_paste = true;
            }
            "focus_window" => {
                focus_count += 1;
                if focus_count > 1 {
                    return Err("input_batch allows at most one focus_window step (no re-focus)".to_string());
                }
                if seen_pointer_or_key {
                    return Err("input_batch forbids focus_window after mouse_click or key_press (no mid-sequence re-focus)".to_string());
                }
                if let Some(h) = step_args.get("hwnd").and_then(Value::as_u64) {
                    if h != target.hwnd {
                        return Err(format!(
                            "input_batch step {idx} focus_window hwnd {h} conflicts with batch target.hwnd {}",
                            target.hwnd
                        ));
                    }
                }
                if let Some(p) = step_args.get("expected_pid").and_then(Value::as_u64) {
                    if p != u64::from(target.expected_pid) {
                        return Err(format!(
                            "input_batch step {idx} focus_window expected_pid {p} conflicts with batch target.expected_pid {}",
                            target.expected_pid
                        ));
                    }
                }
            }
            "mouse_click" | "key_press" => {
                seen_pointer_or_key = true;
                if let Some(st) = step_args.get("target").filter(|v| !v.is_null()) {
                    let parsed: TargetWindowSpec = serde_json::from_value(st.clone())
                        .map_err(|e| format!("input_batch step {idx} invalid 'target': {e}"))?;
                    if parsed.hwnd != target.hwnd || parsed.expected_pid != target.expected_pid {
                        return Err(format!(
                            "input_batch step {idx} target conflicts with batch target (hwnd={}, expected_pid={})",
                            target.hwnd, target.expected_pid
                        ));
                    }
                }
                if op == "key_press" {
                    if is_paste_key_combo(&step_args) {
                        has_clipboard_or_paste = true;
                        if paste_step_index.is_some() {
                            return Err("input_batch allows at most one paste step".to_string());
                        }
                        paste_step_index = Some(idx);
                    }
                    if step_args
                        .get("key")
                        .and_then(Value::as_str)
                        .is_some_and(is_submit_key_name)
                    {
                        has_submit_key = true;
                    }
                }
            }
            _ => unreachable!(),
        }

        validated.push(ValidatedBatchStep {
            op: op.to_string(),
            args: step_args,
            delay_ms,
        });
    }

    if has_clipboard_or_paste && has_submit_key {
        return Err(
            "input_batch forbids combining clipboard/paste steps with Enter/Return submit keys; verify the pasted draft independently before submitting"
                .to_string(),
        );
    }
    if let Some(p_idx) = paste_step_index {
        if p_idx + 1 != validated.len() {
            return Err(
                "input_batch requires any paste step (Ctrl+V / Shift+Insert) to be the final step; trailing clicks or keys are forbidden so the pasted draft is verified independently before submitting"
                    .to_string(),
            );
        }
    }

    let total_steps = validated.len();
    let mut completed_steps: Vec<Value> = Vec::with_capacity(total_steps);

    for (idx, step) in validated.into_iter().enumerate() {
        if let Err(err) = check_deadline(started) {
            return Ok(json!({
                "backend": backend.backend_kind(),
                "op": "input_batch",
                "completed": false,
                "target": { "hwnd": target.hwnd, "expected_pid": target.expected_pid },
                "total_steps": total_steps,
                "completed_count": completed_steps.len(),
                "completed_steps": completed_steps,
                "failed_step_index": idx,
                "failed_op": step.op,
                "error": err
            }));
        }

        let mut merged = step.args;
        let step_result = match step.op.as_str() {
            "set_clipboard_text" => {
                handle_set_clipboard_text(backend, session_loader, &Value::Object(merged))
            }
            "focus_window" => {
                merged.insert("hwnd".to_string(), json!(target.hwnd));
                merged.insert("expected_pid".to_string(), json!(target.expected_pid));
                handle_focus_window(backend, session_loader, &Value::Object(merged))
            }
            "mouse_click" => {
                merged.insert("target".to_string(), target_val.clone());
                handle_mouse_click(backend, session_loader, &Value::Object(merged))
            }
            "key_press" => {
                merged.insert("target".to_string(), target_val.clone());
                handle_key_press(backend, session_loader, &Value::Object(merged))
            }
            _ => unreachable!(),
        };

        match step_result {
            Ok(res) => {
                completed_steps.push(json!({
                    "index": idx,
                    "op": step.op,
                    "result": res
                }));
                if step.delay_ms > 0 && idx + 1 < total_steps {
                    thread::sleep(Duration::from_millis(step.delay_ms));
                }
            }
            Err(err) => {
                return Ok(json!({
                    "backend": backend.backend_kind(),
                    "op": "input_batch",
                    "completed": false,
                    "target": { "hwnd": target.hwnd, "expected_pid": target.expected_pid },
                    "total_steps": total_steps,
                    "completed_count": completed_steps.len(),
                    "completed_steps": completed_steps,
                    "failed_step_index": idx,
                    "failed_op": step.op,
                    "error": err
                }));
            }
        }
    }

    Ok(json!({
        "backend": backend.backend_kind(),
        "op": "input_batch",
        "completed": true,
        "target": { "hwnd": target.hwnd, "expected_pid": target.expected_pid },
        "total_steps": total_steps,
        "completed_count": completed_steps.len(),
        "completed_steps": completed_steps
    }))
}

fn parse_uia_timeout_ms(args: &Value) -> Result<u64, String> {
    let raw = args
        .get("timeout_ms")
        .and_then(Value::as_u64)
        .unwrap_or(crate::uia::DEFAULT_UIA_ACTION_TIMEOUT_MS);
    if !(crate::uia::MIN_UIA_ACTION_TIMEOUT_MS..=crate::uia::HARD_UIA_ACTION_TIMEOUT_MS).contains(&raw) {
        return Err(format!(
            "timeout_ms must be between {} and {}",
            crate::uia::MIN_UIA_ACTION_TIMEOUT_MS,
            crate::uia::HARD_UIA_ACTION_TIMEOUT_MS
        ));
    }
    Ok(raw)
}

fn validate_selector_or_ref_syntax(args: &Value, op_name: &str) -> Result<(), String> {
    let has_selector = args.get("selector").is_some_and(|v| !v.is_null());
    let has_ref = args.get("element_ref").is_some_and(|v| !v.is_null());
    if has_selector && has_ref {
        return Err(format!(
            "{op_name} accepts either 'selector' or 'element_ref', not both"
        ));
    }
    if !has_selector && !has_ref {
        return Err(format!(
            "{op_name} requires either a 'selector' object or an 'element_ref' object"
        ));
    }
    Ok(())
}

fn resolve_selector_or_element_ref(
    backend: &dyn InputBackend,
    args: &Value,
    target: &TargetWindowSpec,
    op_name: &str,
) -> Result<(crate::uia::UiaControlSelector, Option<Value>), String> {
    validate_selector_or_ref_syntax(args, op_name)?;
    if let Some(ref_val) = args.get("element_ref").filter(|v| !v.is_null()) {
        let obj = ref_val
            .as_object()
            .ok_or_else(|| format!("{op_name} element_ref must be an object"))?;
        let snapshot_id = obj
            .get("snapshot_id")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{op_name} element_ref.snapshot_id must be a string"))?;
        let ref_id = obj
            .get("ref")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{op_name} element_ref.ref must be a string"))?;

        let live_proc_creation = if backend.is_mock() {
            None
        } else {
            smh_windows_uia_patterns::snapshots::query_process_creation_time_100ns(
                target.expected_pid,
            )
        };
        let live_window_class = if backend.is_mock() {
            None
        } else {
            smh_windows_uia_patterns::snapshots::query_window_class_name(target.hwnd)
        };
        let (_snap, rec) = smh_windows_uia_patterns::snapshots::load_and_resolve_ref(
            &smh_windows_uia_patterns::snapshots::default_snapshot_dir(),
            snapshot_id,
            ref_id,
            smh_windows_uia_patterns::snapshots::now_epoch_ms(),
            target.hwnd,
            target.expected_pid,
            live_proc_creation,
            live_window_class.as_deref(),
        )
        .map_err(|e| format!("{op_name} element_ref rejected: {e}"))?;

        let expected_bounds_px = if rec.runtime_id.as_deref().is_some_and(|r| !r.is_empty()) {
            None
        } else if rec.bounds_px[2] > 0 && rec.bounds_px[3] > 0 {
            Some(policy::RectPx {
                x: rec.bounds_px[0],
                y: rec.bounds_px[1],
                width: rec.bounds_px[2] as u32,
                height: rec.bounds_px[3] as u32,
            })
        } else {
            None
        };
        let selector = crate::uia::UiaControlSelector {
            role: rec.role,
            name: rec.name,
            automation_id: rec.automation_id,
            expected_bounds_px,
            expected_runtime_id: rec.runtime_id,
        };
        selector.validate()?;
        let meta = json!({
            "snapshot_id": snapshot_id,
            "ref": rec.ref_id,
            "re_resolved_fresh": true,
        });
        return Ok((selector, Some(meta)));
    }

    let sel_val = args
        .get("selector")
        .filter(|v| !v.is_null())
        .ok_or_else(|| "missing required 'selector' object".to_string())?;
    let selector: crate::uia::UiaControlSelector = serde_json::from_value(sel_val.clone())
        .map_err(|e| format!("invalid 'selector' object: {e}"))?;
    selector.validate()?;
    Ok((selector, None))
}

fn parse_preflight_fields_from_map(
    source: &serde_json::Map<String, Value>,
    reject_unknown_keys: bool,
) -> Result<NonInterferencePreflight, String> {
    if reject_unknown_keys {
        for key in source.keys() {
            if key != "require_target_foreground" && key != "min_session_idle_ms" {
                return Err(format!("unknown field '{key}' inside 'preflight'"));
            }
        }
    }
    let require_target_foreground = match source.get("require_target_foreground") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err("'require_target_foreground' must be a boolean".to_string()),
    };
    let min_session_idle_ms = match source.get("min_session_idle_ms") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let ms = v.as_u64().ok_or_else(|| {
                "'min_session_idle_ms' must be a positive integer in 1..=600000".to_string()
            })?;
            if ms == 0 || ms > MAX_PREFLIGHT_IDLE_MS {
                return Err(format!(
                    "'min_session_idle_ms' must be within 1..={MAX_PREFLIGHT_IDLE_MS}"
                ));
            }
            Some(ms)
        }
    };
    Ok(NonInterferencePreflight {
        require_target_foreground,
        min_session_idle_ms,
    })
}

fn parse_non_interference_preflight(args: &Value) -> Result<NonInterferencePreflight, String> {
    let top_map = args
        .as_object()
        .ok_or_else(|| "arguments must be a JSON object".to_string())?;
    let has_top_fg = matches!(top_map.get("require_target_foreground"), Some(v) if !v.is_null());
    let has_top_idle = matches!(top_map.get("min_session_idle_ms"), Some(v) if !v.is_null());
    let has_top_any = has_top_fg || has_top_idle;

    match top_map.get("preflight") {
        None | Some(Value::Null) => parse_preflight_fields_from_map(top_map, false),
        Some(Value::Object(nested)) => {
            if has_top_any {
                return Err(
                    "specify non-interference preflight fields either top-level or inside 'preflight', not both"
                        .to_string(),
                );
            }
            parse_preflight_fields_from_map(nested, true)
        }
        Some(_) => Err("'preflight' must be a JSON object".to_string()),
    }
}

fn parse_set_value_observe(args: &Value) -> Result<Option<uia::UiaSetValueObserveOpts>, String> {
    let Some(raw) = args.get("observe") else { return Ok(None); };
    if raw.is_null() { return Ok(None); }
    let obj = raw.as_object().ok_or_else(|| "observe must be an object".to_string())?;
    for k in obj.keys() {
        if !matches!(k.as_str(), "mode" | "timeout_ms") {
            return Err(format!("unsupported uia_set_value observe field: {k}"));
        }
    }
    match obj.get("mode").and_then(|v| v.as_str()) {
        Some("verify_value") => {}
        _ => return Err("uia_set_value observe.mode must be 'verify_value'".to_string()),
    }
    let timeout_ms = match obj.get("timeout_ms") {
        None | Some(Value::Null) => uia::DEFAULT_OBSERVE_TIMEOUT_MS,
        Some(v) => {
            let ms = v.as_u64().ok_or_else(|| "observe.timeout_ms must be a positive integer".to_string())?;
            if !(uia::MIN_OBSERVE_TIMEOUT_MS..=uia::HARD_OBSERVE_TIMEOUT_MS).contains(&ms) {
                return Err(format!("observe.timeout_ms must be between {} and {}", uia::MIN_OBSERVE_TIMEOUT_MS, uia::HARD_OBSERVE_TIMEOUT_MS));
            }
            ms
        }
    };
    Ok(Some(uia::UiaSetValueObserveOpts { timeout_ms }))
}

fn parse_invoke_observe(args: &Value) -> Result<Option<uia::UiaInvokeObserveOpts>, String> {
    let Some(raw) = args.get("observe") else { return Ok(None); };
    if raw.is_null() { return Ok(None); }
    let obj = raw.as_object().ok_or_else(|| "observe must be an object".to_string())?;
    for k in obj.keys() {
        if !matches!(k.as_str(), "mode" | "max_nodes" | "max_chars" | "interactive_only" | "roles" | "name_contains" | "timeout_ms") {
            return Err(format!("unsupported uia_invoke observe field: {k}"));
        }
    }
    match obj.get("mode").and_then(|v| v.as_str()) {
        Some("window_summary") => {}
        _ => return Err("uia_invoke observe.mode must be 'window_summary'".to_string()),
    }
    let max_nodes = match obj.get("max_nodes") {
        None | Some(Value::Null) => uia::DEFAULT_OBSERVE_MAX_NODES,
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| "observe.max_nodes must be a positive integer".to_string())? as usize;
            if n == 0 || n > uia::HARD_OBSERVE_MAX_NODES {
                return Err(format!("observe.max_nodes must be between 1 and {}", uia::HARD_OBSERVE_MAX_NODES));
            }
            n
        }
    };
    let max_chars = match obj.get("max_chars") {
        None | Some(Value::Null) => uia::DEFAULT_OBSERVE_MAX_CHARS,
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| "observe.max_chars must be a positive integer".to_string())? as usize;
            if !(100..=uia::HARD_OBSERVE_MAX_CHARS).contains(&n) {
                return Err(format!("observe.max_chars must be between 100 and {}", uia::HARD_OBSERVE_MAX_CHARS));
            }
            n
        }
    };
    let interactive_only = match obj.get("interactive_only") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err("observe.interactive_only must be a boolean".to_string()),
    };
    let roles = match obj.get("roles") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(arr)) => {
            if arr.is_empty() || arr.len() > 16 {
                return Err("observe.roles must be a non-empty array with at most 16 entries".to_string());
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let r = item.as_str().map(str::trim).filter(|v| !v.is_empty())
                    .ok_or_else(|| "observe.roles entries must be non-empty strings".to_string())?;
                out.push(r.to_string());
            }
            out
        }
        Some(_) => return Err("observe.roles must be an array of non-empty strings".to_string()),
    };
    let name_contains = match obj.get("name_contains") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() { return Err("observe.name_contains must be a non-empty string".to_string()); }
            Some(t.to_string())
        }
        Some(_) => return Err("observe.name_contains must be a non-empty string".to_string()),
    };
    let timeout_ms = match obj.get("timeout_ms") {
        None | Some(Value::Null) => uia::DEFAULT_OBSERVE_TIMEOUT_MS,
        Some(v) => {
            let ms = v.as_u64().ok_or_else(|| "observe.timeout_ms must be a positive integer".to_string())?;
            if !(uia::MIN_OBSERVE_TIMEOUT_MS..=uia::HARD_OBSERVE_TIMEOUT_MS).contains(&ms) {
                return Err(format!("observe.timeout_ms must be between {} and {}", uia::MIN_OBSERVE_TIMEOUT_MS, uia::HARD_OBSERVE_TIMEOUT_MS));
            }
            ms
        }
    };
    Ok(Some(uia::UiaInvokeObserveOpts { max_nodes, max_chars, interactive_only, roles, name_contains, timeout_ms }))
}

fn handle_uia_set_value(
    backend: &mut dyn InputBackend,
    session_loader: &dyn Fn() -> LocalOperatorSession,
    args: &Value,
) -> Result<Value, String> {
    let started = Instant::now();
    check_deadline(started)?;

    let target = parse_optional_target(args)?
        .ok_or_else(|| "uia_set_value requires explicit 'target' object with hwnd and expected_pid".to_string())?;
    validate_selector_or_ref_syntax(args, "uia_set_value")?;
    let value = args
        .get("value")
        .and_then(Value::as_str)
        .ok_or_else(|| "uia_set_value requires string 'value'".to_string())?;
    let _metrics = validate_clipboard_text(value)?;
    let timeout_ms = parse_uia_timeout_ms(args)?;
    let preflight = parse_non_interference_preflight(args)?;
    let observe_opts = parse_set_value_observe(args)?;

    let session = session_loader();
    let require_native_session = !backend.is_mock() || session.native_execution_allowed;
    session.check_authorized_for_target(&target, require_native_session)?;

    if preflight.is_enabled() {
        let activity = backend.session_activity_status();
        if let Err(denial) =
            evaluate_non_interference_preflight(&activity, target.hwnd, &preflight, "preflight")
        {
            return Ok(json!({
                "backend": backend.backend_kind(),
                "op": "uia_set_value",
                "scope": session.scope.as_str(),
                "hwnd": target.hwnd,
                "pid": target.expected_pid,
                "denied": true,
                "mutated": false,
                "denial": denial,
                "elapsed_ms": started.elapsed().as_millis() as u64
            }));
        }
    }

    let (selector, resolved_ref) =
        resolve_selector_or_element_ref(backend, args, &target, "uia_set_value")?;

    let pre_mutate_recheck = || -> Result<(), String> {
        check_deadline(started)?;
        let fresh_sess = session_loader();
        fresh_sess.check_authorized_for_target(&target, require_native_session)
    };
    let (verified, was_foreground, outcome) = match backend.uia_set_value(
        &target,
        &selector,
        value,
        timeout_ms,
        &preflight,
        &pre_mutate_recheck,
    )? {
        UiaPreflightOutcome::Denied(denial) => {
            return Ok(json!({
                "backend": backend.backend_kind(),
                "op": "uia_set_value",
                "scope": session.scope.as_str(),
                "hwnd": target.hwnd,
                "pid": target.expected_pid,
                "denied": true,
                "mutated": false,
                "denial": denial,
                "elapsed_ms": started.elapsed().as_millis() as u64
            }));
        }
        UiaPreflightOutcome::Executed(res) => res,
    };

    let observation = observe_opts.map(|obs_opts| {
        if let Err(err) = check_deadline(started) {
            uia::value_observation_error("timeout", value, 0, format!("plugin deadline exceeded before post-action observation: {err}"))
        } else {
            backend.observe_uia_control_value_fresh(&target, &selector, value, &obs_opts)
        }
    });
    let independent_verification_required = match &observation {
        Some(obs) => !obs.exact_match,
        None => outcome.independent_verification_required,
    };
    let mut payload = json!({
        "backend": backend.backend_kind(),
        "op": "uia_set_value",
        "scope": session.scope.as_str(),
        "hwnd": verified.hwnd,
        "pid": verified.pid,
        "denied": false,
        "mutated": true,
        "was_foreground": was_foreground,
        "foreground_before_hwnd": outcome.foreground_before_hwnd,
        "foreground_after_hwnd": outcome.foreground_after_hwnd,
        "foreground_changed": outcome.foreground_changed,
        "element": outcome.element,
        "written_utf8_bytes": outcome.written_utf8_bytes,
        "readback_utf8_bytes": outcome.readback_utf8_bytes,
        "verified_value_matches": outcome.verified_value_matches,
        "immediate_readback_matches": outcome.immediate_readback_matches,
        "readback_scope": outcome.readback_scope,
        "independent_verification_required": independent_verification_required,
        "diagnostics": outcome.diagnostics,
        "elapsed_ms": outcome.elapsed_ms
    });
    if let Some(rr) = resolved_ref {
        if let Some(map) = payload.as_object_mut() {
            map.insert("resolved_ref".to_string(), rr);
        }
    }
    if let Some(obs) = observation {
        if let Some(map) = payload.as_object_mut() {
            map.insert("observation".to_string(), serde_json::to_value(obs).unwrap_or(Value::Null));
            map.insert("total_elapsed_ms".to_string(), json!(started.elapsed().as_millis() as u64));
        }
    }
    Ok(payload)
}

fn handle_uia_invoke(
    backend: &mut dyn InputBackend,
    session_loader: &dyn Fn() -> LocalOperatorSession,
    args: &Value,
) -> Result<Value, String> {
    let started = Instant::now();
    check_deadline(started)?;

    let target = parse_optional_target(args)?
        .ok_or_else(|| "uia_invoke requires explicit 'target' object with hwnd and expected_pid".to_string())?;
    validate_selector_or_ref_syntax(args, "uia_invoke")?;
    let timeout_ms = parse_uia_timeout_ms(args)?;
    let preflight = parse_non_interference_preflight(args)?;
    let observe_opts = parse_invoke_observe(args)?;

    let session = session_loader();
    let require_native_session = !backend.is_mock() || session.native_execution_allowed;
    session.check_authorized_for_target(&target, require_native_session)?;

    if preflight.is_enabled() {
        let activity = backend.session_activity_status();
        if let Err(denial) =
            evaluate_non_interference_preflight(&activity, target.hwnd, &preflight, "preflight")
        {
            return Ok(json!({
                "backend": backend.backend_kind(),
                "op": "uia_invoke",
                "scope": session.scope.as_str(),
                "hwnd": target.hwnd,
                "pid": target.expected_pid,
                "denied": true,
                "mutated": false,
                "invoked": false,
                "denial": denial,
                "elapsed_ms": started.elapsed().as_millis() as u64
            }));
        }
    }

    let (selector, resolved_ref) =
        resolve_selector_or_element_ref(backend, args, &target, "uia_invoke")?;

    let pre_mutate_recheck = || -> Result<(), String> {
        check_deadline(started)?;
        let fresh_sess = session_loader();
        fresh_sess.check_authorized_for_target(&target, require_native_session)
    };
    let (verified, was_foreground, outcome) = match backend.uia_invoke(
        &target,
        &selector,
        timeout_ms,
        &preflight,
        &pre_mutate_recheck,
    )? {
        UiaPreflightOutcome::Denied(denial) => {
            return Ok(json!({
                "backend": backend.backend_kind(),
                "op": "uia_invoke",
                "scope": session.scope.as_str(),
                "hwnd": target.hwnd,
                "pid": target.expected_pid,
                "denied": true,
                "mutated": false,
                "invoked": false,
                "denial": denial,
                "elapsed_ms": started.elapsed().as_millis() as u64
            }));
        }
        UiaPreflightOutcome::Executed(res) => res,
    };

    let observation = observe_opts.map(|obs_opts| {
        if let Err(err) = check_deadline(started) {
            uia::window_observation_error("timeout", obs_opts.has_filters(), 0, format!("plugin deadline exceeded before post-action observation: {err}"))
        } else {
            backend.observe_uia_window_summary_fresh(&target, &obs_opts)
        }
    });
    let mut payload = json!({
        "backend": backend.backend_kind(),
        "op": "uia_invoke",
        "scope": session.scope.as_str(),
        "hwnd": verified.hwnd,
        "pid": verified.pid,
        "denied": false,
        "mutated": true,
        "was_foreground": was_foreground,
        "foreground_before_hwnd": outcome.foreground_before_hwnd,
        "foreground_after_hwnd": outcome.foreground_after_hwnd,
        "foreground_changed": outcome.foreground_changed,
        "element": outcome.element,
        "invoked": true,
        "diagnostics": outcome.diagnostics,
        "elapsed_ms": outcome.elapsed_ms
    });
    if let Some(rr) = resolved_ref {
        if let Some(map) = payload.as_object_mut() {
            map.insert("resolved_ref".to_string(), rr);
        }
    }
    if let Some(obs) = observation {
        if let Some(map) = payload.as_object_mut() {
            map.insert("observation".to_string(), serde_json::to_value(obs).unwrap_or(Value::Null));
            map.insert("total_elapsed_ms".to_string(), json!(started.elapsed().as_millis() as u64));
        }
    }
    Ok(payload)
}

fn handle_uia_toggle(
    backend: &mut dyn InputBackend,
    session_loader: &dyn Fn() -> LocalOperatorSession,
    args: &Value,
) -> Result<Value, String> {
    let started = Instant::now();
    check_deadline(started)?;

    let target = parse_optional_target(args)?
        .ok_or_else(|| "uia_toggle requires explicit 'target' object with hwnd and expected_pid".to_string())?;
    validate_selector_or_ref_syntax(args, "uia_toggle")?;
    let timeout_ms = parse_uia_timeout_ms(args)?;
    let preflight = parse_non_interference_preflight(args)?;

    let session = session_loader();
    let require_native_session = !backend.is_mock() || session.native_execution_allowed;
    session.check_authorized_for_target(&target, require_native_session)?;

    if preflight.is_enabled() {
        let activity = backend.session_activity_status();
        if let Err(denial) =
            evaluate_non_interference_preflight(&activity, target.hwnd, &preflight, "preflight")
        {
            return Ok(json!({
                "backend": backend.backend_kind(),
                "op": "uia_toggle",
                "scope": session.scope.as_str(),
                "hwnd": target.hwnd,
                "pid": target.expected_pid,
                "denied": true,
                "mutated": false,
                "toggled": false,
                "denial": denial,
                "elapsed_ms": started.elapsed().as_millis() as u64
            }));
        }
    }

    let (selector, resolved_ref) =
        resolve_selector_or_element_ref(backend, args, &target, "uia_toggle")?;

    let pre_mutate_recheck = || -> Result<(), String> {
        check_deadline(started)?;
        let fresh_sess = session_loader();
        fresh_sess.check_authorized_for_target(&target, require_native_session)
    };
    let (verified, was_foreground, outcome) = match backend.uia_toggle(
        &target,
        &selector,
        timeout_ms,
        &preflight,
        &pre_mutate_recheck,
    )? {
        UiaPreflightOutcome::Denied(denial) => {
            return Ok(json!({
                "backend": backend.backend_kind(),
                "op": "uia_toggle",
                "scope": session.scope.as_str(),
                "hwnd": target.hwnd,
                "pid": target.expected_pid,
                "denied": true,
                "mutated": false,
                "toggled": false,
                "denial": denial,
                "elapsed_ms": started.elapsed().as_millis() as u64
            }));
        }
        UiaPreflightOutcome::Executed(res) => res,
    };

    let mut payload = json!({
        "backend": backend.backend_kind(),
        "op": "uia_toggle",
        "scope": session.scope.as_str(),
        "hwnd": verified.hwnd,
        "pid": verified.pid,
        "denied": false,
        "mutated": true,
        "toggled": true,
        "was_foreground": was_foreground,
        "foreground_before_hwnd": outcome.foreground_before_hwnd,
        "foreground_after_hwnd": outcome.foreground_after_hwnd,
        "foreground_changed": outcome.foreground_changed,
        "element": outcome.element,
        "toggle_state_before": outcome.toggle_state_before,
        "toggle_state_after": outcome.toggle_state_after,
        "state_changed": outcome.state_changed,
        "readback_scope": outcome.readback_scope,
        "independent_verification_required": outcome.independent_verification_required,
        "diagnostics": outcome.diagnostics,
        "elapsed_ms": outcome.elapsed_ms
    });
    if let Some(rr) = resolved_ref {
        if let Some(map) = payload.as_object_mut() {
            map.insert("resolved_ref".to_string(), rr);
        }
    }
    Ok(payload)
}

fn handle_uia_select(
    backend: &mut dyn InputBackend,
    session_loader: &dyn Fn() -> LocalOperatorSession,
    args: &Value,
) -> Result<Value, String> {
    let started = Instant::now();
    check_deadline(started)?;

    let target = parse_optional_target(args)?
        .ok_or_else(|| "uia_select requires explicit 'target' object with hwnd and expected_pid".to_string())?;
    validate_selector_or_ref_syntax(args, "uia_select")?;
    let timeout_ms = parse_uia_timeout_ms(args)?;
    let preflight = parse_non_interference_preflight(args)?;

    let session = session_loader();
    let require_native_session = !backend.is_mock() || session.native_execution_allowed;
    session.check_authorized_for_target(&target, require_native_session)?;

    if preflight.is_enabled() {
        let activity = backend.session_activity_status();
        if let Err(denial) =
            evaluate_non_interference_preflight(&activity, target.hwnd, &preflight, "preflight")
        {
            return Ok(json!({
                "backend": backend.backend_kind(),
                "op": "uia_select",
                "scope": session.scope.as_str(),
                "hwnd": target.hwnd,
                "pid": target.expected_pid,
                "denied": true,
                "mutated": false,
                "selected": false,
                "denial": denial,
                "elapsed_ms": started.elapsed().as_millis() as u64
            }));
        }
    }

    let (selector, resolved_ref) =
        resolve_selector_or_element_ref(backend, args, &target, "uia_select")?;

    let pre_mutate_recheck = || -> Result<(), String> {
        check_deadline(started)?;
        let fresh_sess = session_loader();
        fresh_sess.check_authorized_for_target(&target, require_native_session)
    };
    let (verified, was_foreground, outcome) = match backend.uia_select(
        &target,
        &selector,
        timeout_ms,
        &preflight,
        &pre_mutate_recheck,
    )? {
        UiaPreflightOutcome::Denied(denial) => {
            return Ok(json!({
                "backend": backend.backend_kind(),
                "op": "uia_select",
                "scope": session.scope.as_str(),
                "hwnd": target.hwnd,
                "pid": target.expected_pid,
                "denied": true,
                "mutated": false,
                "selected": false,
                "denial": denial,
                "elapsed_ms": started.elapsed().as_millis() as u64
            }));
        }
        UiaPreflightOutcome::Executed(res) => res,
    };

    let mut payload = json!({
        "backend": backend.backend_kind(),
        "op": "uia_select",
        "scope": session.scope.as_str(),
        "hwnd": verified.hwnd,
        "pid": verified.pid,
        "denied": false,
        "mutated": true,
        "selected": true,
        "was_foreground": was_foreground,
        "foreground_before_hwnd": outcome.foreground_before_hwnd,
        "foreground_after_hwnd": outcome.foreground_after_hwnd,
        "foreground_changed": outcome.foreground_changed,
        "element": outcome.element,
        "is_selected_before": outcome.is_selected_before,
        "is_selected_after": outcome.is_selected_after,
        "state_changed": outcome.state_changed,
        "readback_scope": outcome.readback_scope,
        "independent_verification_required": outcome.independent_verification_required,
        "diagnostics": outcome.diagnostics,
        "elapsed_ms": outcome.elapsed_ms
    });
    if let Some(rr) = resolved_ref {
        if let Some(map) = payload.as_object_mut() {
            map.insert("resolved_ref".to_string(), rr);
        }
    }
    Ok(payload)
}

fn handle_uia_expand_collapse(
    backend: &mut dyn InputBackend,
    session_loader: &dyn Fn() -> LocalOperatorSession,
    args: &Value,
) -> Result<Value, String> {
    let started = Instant::now();
    check_deadline(started)?;
    let target = parse_optional_target(args)?
        .ok_or_else(|| "uia_expand_collapse requires explicit 'target' object with hwnd and expected_pid".to_string())?;
    validate_selector_or_ref_syntax(args, "uia_expand_collapse")?;
    let action_raw = args.get("action").and_then(|v| v.as_str()).unwrap_or("").trim().to_ascii_lowercase();
    let action = match action_raw.as_str() {
        "expand" => "expand",
        "collapse" => "collapse",
        _ => return Err("uia_expand_collapse requires explicit 'action': \"expand\" or \"collapse\"".to_string()),
    };
    let timeout_ms = parse_uia_timeout_ms(args)?;
    let preflight = parse_non_interference_preflight(args)?;
    let session = session_loader();
    let require_native_session = !backend.is_mock() || session.native_execution_allowed;
    session.check_authorized_for_target(&target, require_native_session)?;

    if preflight.is_enabled() {
        let activity = backend.session_activity_status();
        if let Err(denial) = evaluate_non_interference_preflight(&activity, target.hwnd, &preflight, "preflight") {
            return Ok(json!({
                "backend": backend.backend_kind(), "op": "uia_expand_collapse",
                "scope": session.scope.as_str(), "hwnd": target.hwnd, "pid": target.expected_pid,
                "denied": true, "mutated": false, "denial": denial,
                "elapsed_ms": started.elapsed().as_millis() as u64
            }));
        }
    }
    let (selector, resolved_ref) = resolve_selector_or_element_ref(backend, args, &target, "uia_expand_collapse")?;
    let pre_mutate_recheck = || -> Result<(), String> {
        check_deadline(started)?;
        let fresh_sess = session_loader();
        fresh_sess.check_authorized_for_target(&target, require_native_session)
    };
    let (verified, was_foreground, outcome) = match backend.uia_expand_collapse(&target, &selector, action, timeout_ms, &preflight, &pre_mutate_recheck)? {
        UiaPreflightOutcome::Denied(denial) => {
            return Ok(json!({
                "backend": backend.backend_kind(), "op": "uia_expand_collapse",
                "scope": session.scope.as_str(), "hwnd": target.hwnd, "pid": target.expected_pid,
                "denied": true, "mutated": false, "denial": denial,
                "elapsed_ms": started.elapsed().as_millis() as u64
            }));
        }
        UiaPreflightOutcome::Executed(res) => res,
    };
    let mut payload = json!({
        "backend": backend.backend_kind(), "op": "uia_expand_collapse",
        "scope": session.scope.as_str(), "hwnd": verified.hwnd, "pid": verified.pid,
        "denied": false, "mutated": true, "requested_action": outcome.requested_action,
        "was_foreground": was_foreground,
        "foreground_before_hwnd": outcome.foreground_before_hwnd,
        "foreground_after_hwnd": outcome.foreground_after_hwnd,
        "foreground_changed": outcome.foreground_changed,
        "element": outcome.element,
        "state_before": outcome.state_before, "state_after": outcome.state_after,
        "state_changed": outcome.state_changed, "post_read_error": outcome.post_read_error,
        "readback_scope": outcome.readback_scope,
        "independent_verification_required": outcome.independent_verification_required,
        "diagnostics": outcome.diagnostics, "elapsed_ms": outcome.elapsed_ms
    });
    if let Some(rr) = resolved_ref { if let Some(m) = payload.as_object_mut() { m.insert("resolved_ref".into(), rr); } }
    Ok(payload)
}

fn handle_uia_scroll(
    backend: &mut dyn InputBackend,
    session_loader: &dyn Fn() -> LocalOperatorSession,
    args: &Value,
) -> Result<Value, String> {
    let started = Instant::now();
    check_deadline(started)?;
    let target = parse_optional_target(args)?
        .ok_or_else(|| "uia_scroll requires explicit 'target' object with hwnd and expected_pid".to_string())?;
    validate_selector_or_ref_syntax(args, "uia_scroll")?;
    let h_str = args.get("horizontal_amount").and_then(|v| v.as_str()).unwrap_or("no_amount");
    let v_str = args.get("vertical_amount").and_then(|v| v.as_str()).unwrap_or("no_amount");
    let horizontal = smh_windows_uia_patterns::ScrollAmount::parse(h_str)?;
    let vertical = smh_windows_uia_patterns::ScrollAmount::parse(v_str)?;
    if horizontal == smh_windows_uia_patterns::ScrollAmount::NoAmount && vertical == smh_windows_uia_patterns::ScrollAmount::NoAmount {
        return Err("uia_scroll requires at least one of 'horizontal_amount' or 'vertical_amount' to be non-zero (not no_amount)".to_string());
    }
    let timeout_ms = parse_uia_timeout_ms(args)?;
    let preflight = parse_non_interference_preflight(args)?;
    let session = session_loader();
    let require_native_session = !backend.is_mock() || session.native_execution_allowed;
    session.check_authorized_for_target(&target, require_native_session)?;

    if preflight.is_enabled() {
        let activity = backend.session_activity_status();
        if let Err(denial) = evaluate_non_interference_preflight(&activity, target.hwnd, &preflight, "preflight") {
            return Ok(json!({
                "backend": backend.backend_kind(), "op": "uia_scroll",
                "scope": session.scope.as_str(), "hwnd": target.hwnd, "pid": target.expected_pid,
                "denied": true, "mutated": false, "denial": denial,
                "elapsed_ms": started.elapsed().as_millis() as u64
            }));
        }
    }
    let (selector, resolved_ref) = resolve_selector_or_element_ref(backend, args, &target, "uia_scroll")?;
    let pre_mutate_recheck = || -> Result<(), String> {
        check_deadline(started)?;
        let fresh_sess = session_loader();
        fresh_sess.check_authorized_for_target(&target, require_native_session)
    };
    let (verified, was_foreground, outcome) = match backend.uia_scroll(&target, &selector, horizontal, vertical, timeout_ms, &preflight, &pre_mutate_recheck)? {
        UiaPreflightOutcome::Denied(denial) => {
            return Ok(json!({
                "backend": backend.backend_kind(), "op": "uia_scroll",
                "scope": session.scope.as_str(), "hwnd": target.hwnd, "pid": target.expected_pid,
                "denied": true, "mutated": false, "denial": denial,
                "elapsed_ms": started.elapsed().as_millis() as u64
            }));
        }
        UiaPreflightOutcome::Executed(res) => res,
    };
    let mut payload = json!({
        "backend": backend.backend_kind(), "op": "uia_scroll",
        "scope": session.scope.as_str(), "hwnd": verified.hwnd, "pid": verified.pid,
        "denied": false, "mutated": true, "was_foreground": was_foreground,
        "horizontal_amount": outcome.horizontal_amount, "vertical_amount": outcome.vertical_amount,
        "foreground_before_hwnd": outcome.foreground_before_hwnd,
        "foreground_after_hwnd": outcome.foreground_after_hwnd,
        "foreground_changed": outcome.foreground_changed,
        "element": outcome.element,
        "state_before": outcome.state_before, "state_after": outcome.state_after,
        "state_changed": outcome.state_changed, "post_read_error": outcome.post_read_error,
        "readback_scope": outcome.readback_scope,
        "independent_verification_required": outcome.independent_verification_required,
        "diagnostics": outcome.diagnostics, "elapsed_ms": outcome.elapsed_ms
    });
    if let Some(rr) = resolved_ref { if let Some(m) = payload.as_object_mut() { m.insert("resolved_ref".into(), rr); } }
    Ok(payload)
}

fn parse_uia_selector_object(val: &Value, field_name: &str) -> Result<crate::uia::UiaControlSelector, String> {
    let obj = val.as_object().ok_or_else(|| format!("{field_name} must be an object"))?;
    let role = match obj.get("role") {
        None | Some(Value::Null) => None,
        Some(v) => Some(v.as_str().ok_or_else(|| format!("{field_name}.role must be string"))?.trim().to_string()).filter(|s| !s.is_empty()),
    };
    let name = match obj.get("name") {
        None | Some(Value::Null) => None,
        Some(v) => Some(v.as_str().ok_or_else(|| format!("{field_name}.name must be string"))?.to_string()).filter(|s| !s.is_empty()),
    };
    let automation_id = match obj.get("automation_id") {
        None | Some(Value::Null) => None,
        Some(v) => Some(v.as_str().ok_or_else(|| format!("{field_name}.automation_id must be string"))?.to_string()).filter(|s| !s.is_empty()),
    };
    if role.is_none() && name.is_none() && automation_id.is_none() {
        return Err(format!("{field_name} must specify at least one of role, name, or automation_id"));
    }
    Ok(crate::uia::UiaControlSelector { role: role.unwrap_or_default(), name, automation_id, expected_bounds_px: None, expected_runtime_id: None })
}

fn handle_uia_realize_item(
    backend: &mut dyn InputBackend,
    session_loader: &dyn Fn() -> LocalOperatorSession,
    args: &Value,
) -> Result<Value, String> {
    let started = Instant::now();
    check_deadline(started)?;
    let target = parse_optional_target(args)?
        .ok_or_else(|| "uia_realize_item requires explicit 'target' object with hwnd and expected_pid".to_string())?;
    let container_val = args
        .get("container_selector")
        .ok_or_else(|| "uia_realize_item requires explicit 'container_selector' object targeting the ItemContainer".to_string())?;
    let container_selector = parse_uia_selector_object(container_val, "container_selector")?;
    let item_val = args
        .get("selector")
        .ok_or_else(|| "uia_realize_item requires explicit 'selector' object with exact name or automation_id".to_string())?;
    let item_selector = parse_uia_selector_object(item_val, "selector")?;
    if item_selector.name.is_none() && item_selector.automation_id.is_none() {
        return Err("uia_realize_item requires exact selector.name or selector.automation_id".to_string());
    }
    let timeout_ms = parse_uia_timeout_ms(args)?;
    let preflight = parse_non_interference_preflight(args)?;
    let session = session_loader();
    let require_native_session = !backend.is_mock() || session.native_execution_allowed;
    session.check_authorized_for_target(&target, require_native_session)?;

    if preflight.is_enabled() {
        let activity = backend.session_activity_status();
        if let Err(denial) = evaluate_non_interference_preflight(&activity, target.hwnd, &preflight, "preflight") {
            return Ok(json!({
                "backend": backend.backend_kind(), "op": "uia_realize_item",
                "scope": session.scope.as_str(), "hwnd": target.hwnd, "pid": target.expected_pid,
                "denied": true, "mutated": false, "denial": denial,
                "elapsed_ms": started.elapsed().as_millis() as u64
            }));
        }
    }
    let pre_mutate_recheck = || -> Result<(), String> {
        check_deadline(started)?;
        let fresh_sess = session_loader();
        fresh_sess.check_authorized_for_target(&target, require_native_session)
    };
    let (verified, was_foreground, outcome) = match backend.uia_realize_item(
        &target, &container_selector, &item_selector, timeout_ms, &preflight, &pre_mutate_recheck,
    )? {
        UiaPreflightOutcome::Denied(denial) => {
            return Ok(json!({
                "backend": backend.backend_kind(), "op": "uia_realize_item",
                "scope": session.scope.as_str(), "hwnd": target.hwnd, "pid": target.expected_pid,
                "denied": true, "mutated": false, "denial": denial,
                "elapsed_ms": started.elapsed().as_millis() as u64
            }));
        }
        UiaPreflightOutcome::Executed(res) => res,
    };
    Ok(json!({
        "backend": backend.backend_kind(), "op": "uia_realize_item",
        "scope": session.scope.as_str(), "hwnd": verified.hwnd, "pid": verified.pid,
        "denied": false, "mutated": outcome.realized,
        "already_materialized": outcome.already_materialized,
        "realized": outcome.realized,
        "was_foreground": was_foreground,
        "foreground_before_hwnd": outcome.foreground_before_hwnd,
        "foreground_after_hwnd": outcome.foreground_after_hwnd,
        "foreground_changed": outcome.foreground_changed,
        "container": outcome.container,
        "element": outcome.element,
        "supports_scroll_item_after": outcome.supports_scroll_item_after,
        "is_offscreen_after": outcome.is_offscreen_after,
        "bounds_after_px": outcome.bounds_after_px,
        "readback_scope": outcome.readback_scope,
        "independent_verification_required": outcome.independent_verification_required,
        "diagnostics": outcome.diagnostics,
        "elapsed_ms": outcome.elapsed_ms
    }))
}

fn handle_uia_scroll_into_view(
    backend: &mut dyn InputBackend,
    session_loader: &dyn Fn() -> LocalOperatorSession,
    args: &Value,
) -> Result<Value, String> {
    let started = Instant::now();
    check_deadline(started)?;
    let target = parse_optional_target(args)?
        .ok_or_else(|| "uia_scroll_into_view requires explicit 'target' object with hwnd and expected_pid".to_string())?;
    validate_selector_or_ref_syntax(args, "uia_scroll_into_view")?;
    let timeout_ms = parse_uia_timeout_ms(args)?;
    let preflight = parse_non_interference_preflight(args)?;
    let session = session_loader();
    let require_native_session = !backend.is_mock() || session.native_execution_allowed;
    session.check_authorized_for_target(&target, require_native_session)?;

    if preflight.is_enabled() {
        let activity = backend.session_activity_status();
        if let Err(denial) = evaluate_non_interference_preflight(&activity, target.hwnd, &preflight, "preflight") {
            return Ok(json!({
                "backend": backend.backend_kind(), "op": "uia_scroll_into_view",
                "scope": session.scope.as_str(), "hwnd": target.hwnd, "pid": target.expected_pid,
                "denied": true, "mutated": false, "denial": denial,
                "elapsed_ms": started.elapsed().as_millis() as u64
            }));
        }
    }
    let (selector, resolved_ref) = resolve_selector_or_element_ref(backend, args, &target, "uia_scroll_into_view")?;
    let pre_mutate_recheck = || -> Result<(), String> {
        check_deadline(started)?;
        let fresh_sess = session_loader();
        fresh_sess.check_authorized_for_target(&target, require_native_session)
    };
    let (verified, was_foreground, outcome) = match backend.uia_scroll_into_view(&target, &selector, timeout_ms, &preflight, &pre_mutate_recheck)? {
        UiaPreflightOutcome::Denied(denial) => {
            return Ok(json!({
                "backend": backend.backend_kind(), "op": "uia_scroll_into_view",
                "scope": session.scope.as_str(), "hwnd": target.hwnd, "pid": target.expected_pid,
                "denied": true, "mutated": false, "denial": denial,
                "elapsed_ms": started.elapsed().as_millis() as u64
            }));
        }
        UiaPreflightOutcome::Executed(res) => res,
    };
    let mut payload = json!({
        "backend": backend.backend_kind(), "op": "uia_scroll_into_view",
        "scope": session.scope.as_str(), "hwnd": verified.hwnd, "pid": verified.pid,
        "denied": false, "mutated": true, "was_foreground": was_foreground,
        "foreground_before_hwnd": outcome.foreground_before_hwnd,
        "foreground_after_hwnd": outcome.foreground_after_hwnd,
        "foreground_changed": outcome.foreground_changed,
        "element": outcome.element,
        "is_offscreen_before": outcome.is_offscreen_before,
        "is_offscreen_after": outcome.is_offscreen_after,
        "bounds_before_px": outcome.bounds_before_px,
        "bounds_after_px": outcome.bounds_after_px,
        "visibility_or_bounds_changed": outcome.visibility_or_bounds_changed,
        "post_read_error": outcome.post_read_error,
        "readback_scope": outcome.readback_scope,
        "independent_verification_required": outcome.independent_verification_required,
        "diagnostics": outcome.diagnostics, "elapsed_ms": outcome.elapsed_ms
    });
    if let Some(rr) = resolved_ref { if let Some(m) = payload.as_object_mut() { m.insert("resolved_ref".into(), rr); } }
    Ok(payload)
}

fn handle_uia_set_range_value(
    backend: &mut dyn InputBackend,
    session_loader: &dyn Fn() -> LocalOperatorSession,
    args: &Value,
) -> Result<Value, String> {
    let started = Instant::now();
    check_deadline(started)?;
    let target = parse_optional_target(args)?
        .ok_or_else(|| "uia_set_range_value requires explicit 'target' object with hwnd and expected_pid".to_string())?;
    validate_selector_or_ref_syntax(args, "uia_set_range_value")?;
    let value = args.get("value").and_then(|v| v.as_f64())
        .ok_or_else(|| "uia_set_range_value requires finite numeric 'value'".to_string())?;
    if !value.is_finite() {
        return Err("uia_set_range_value 'value' must be finite".to_string());
    }
    let timeout_ms = parse_uia_timeout_ms(args)?;
    let preflight = parse_non_interference_preflight(args)?;
    let session = session_loader();
    let require_native_session = !backend.is_mock() || session.native_execution_allowed;
    session.check_authorized_for_target(&target, require_native_session)?;

    if preflight.is_enabled() {
        let activity = backend.session_activity_status();
        if let Err(denial) = evaluate_non_interference_preflight(&activity, target.hwnd, &preflight, "preflight") {
            return Ok(json!({
                "backend": backend.backend_kind(), "op": "uia_set_range_value",
                "scope": session.scope.as_str(), "hwnd": target.hwnd, "pid": target.expected_pid,
                "denied": true, "mutated": false, "denial": denial,
                "elapsed_ms": started.elapsed().as_millis() as u64
            }));
        }
    }
    let (selector, resolved_ref) = resolve_selector_or_element_ref(backend, args, &target, "uia_set_range_value")?;
    let pre_mutate_recheck = || -> Result<(), String> {
        check_deadline(started)?;
        let fresh_sess = session_loader();
        fresh_sess.check_authorized_for_target(&target, require_native_session)
    };
    let (verified, was_foreground, outcome) = match backend.uia_set_range_value(&target, &selector, value, timeout_ms, &preflight, &pre_mutate_recheck)? {
        UiaPreflightOutcome::Denied(denial) => {
            return Ok(json!({
                "backend": backend.backend_kind(), "op": "uia_set_range_value",
                "scope": session.scope.as_str(), "hwnd": target.hwnd, "pid": target.expected_pid,
                "denied": true, "mutated": false, "denial": denial,
                "elapsed_ms": started.elapsed().as_millis() as u64
            }));
        }
        UiaPreflightOutcome::Executed(res) => res,
    };
    let mut payload = json!({
        "backend": backend.backend_kind(), "op": "uia_set_range_value",
        "scope": session.scope.as_str(), "hwnd": verified.hwnd, "pid": verified.pid,
        "denied": false, "mutated": true, "was_foreground": was_foreground,
        "target_value": outcome.target_value,
        "foreground_before_hwnd": outcome.foreground_before_hwnd,
        "foreground_after_hwnd": outcome.foreground_after_hwnd,
        "foreground_changed": outcome.foreground_changed,
        "element": outcome.element,
        "state_before": outcome.state_before, "state_after": outcome.state_after,
        "value_changed": outcome.value_changed, "matches_target": outcome.matches_target,
        "post_read_error": outcome.post_read_error,
        "readback_scope": outcome.readback_scope,
        "independent_verification_required": outcome.independent_verification_required,
        "diagnostics": outcome.diagnostics, "elapsed_ms": outcome.elapsed_ms
    });
    if let Some(rr) = resolved_ref { if let Some(m) = payload.as_object_mut() { m.insert("resolved_ref".into(), rr); } }
    Ok(payload)
}

fn main() {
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
    let use_mock = env::var("SMH_WINDOWS_GUI_INPUT_MOCK").as_deref() == Ok("1");
    let session_init = LocalOperatorSession::from_env();
    if !use_mock
        && session_init.native_execution_allowed
        && session_init.validate_native_session_controls().is_ok()
        && matches!(
            op,
            "focus_window"
                | "mouse_move"
                | "mouse_click"
                | "mouse_drag"
                | "mouse_scroll"
                | "key_press"
                | "type_text"
                | "set_clipboard_text"
                | "get_clipboard_text"
                | "input_batch"
                | "guarded_batch"
        )
    {
        // Obvious local operator terminal indication (never logs typed text or args).
        let lifetime_label = match session_init.lifetime_mode {
            policy::SessionLifetimeMode::OwnerBound => format!(
                "owner_bound(owner_pid={},unlimited)",
                session_init.owner_identity.as_ref().map(|o| o.pid).unwrap_or(0)
            ),
            policy::SessionLifetimeMode::Timed => format!(
                "timed(remaining_secs={})",
                session_init.remaining_secs().unwrap_or(0)
            ),
            policy::SessionLifetimeMode::Unconfigured => "unconfigured".to_string(),
        };
        let _ = writeln!(
            io::stderr(),
            "[windows_gui_input] LOCAL NATIVE SESSION ACTIVE: scope={} lifetime={} op={op} pinned_hwnd={} pinned_pid={} stop_file={} (create stop file or close launcher terminal to halt immediately)",
            session_init.scope.as_str(),
            lifetime_label,
            session_init.allowed_hwnd.unwrap_or(0),
            session_init.allowed_pid.unwrap_or(0),
            session_init.stop_file_path.as_deref().unwrap_or("<unset>"),
        );
    }
    let mut backend: Box<dyn InputBackend> = if use_mock {
        Box::new(mock::MockInputBackend::from_env())
    } else {
        Box::new(win32::RealWindowsInputBackend::new(
            session_init.native_execution_allowed,
        ))
    };
    let t_plugin = std::time::Instant::now();
    let request_id = env::var("SMH_REQUEST_ID").ok().filter(|s| !s.trim().is_empty());
    let resp = match handle_op(backend.as_mut(), &LocalOperatorSession::from_env, op, &args) {
        Ok(mut result) => {
            if let Some(obj) = result.as_object_mut() {
                obj.insert("plugin_total_ms".to_string(), json!(t_plugin.elapsed().as_millis() as u64));
                if let Some(ref rid) = request_id {
                    obj.insert("request_id".to_string(), json!(rid));
                }
            }
            json!({ "ok": true, "result": result })
        }
        Err(error) => json!({ "ok": false, "error": error }),
    };
    let _ = writeln!(io::stdout(), "{resp}");
    let _ = io::stdout().flush();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::{MockEvent, MockInputBackend};

    fn consented_session() -> LocalOperatorSession {
        LocalOperatorSession {
            scope: SessionScope::Window,
            lifetime_mode: policy::SessionLifetimeMode::Unconfigured,
            consent_granted: true,
            stop_engaged: false,
            stop_file_path: None,
            stop_file_usable: false,
            expires_at: None,
            expires_file_path: None,
            owner_file_path: None,
            owner_identity: None,
            owner_liveness: None,
            allowed_hwnd: None,
            allowed_pid: None,
            native_execution_allowed: false,
            config_errors: Vec::new(),
            now_secs: 1_700_000_000,
        }
    }

    fn consented_desktop_session() -> LocalOperatorSession {
        LocalOperatorSession {
            scope: SessionScope::Desktop,
            ..consented_session()
        }
    }

    fn target_1001() -> Value {
        json!({
            "hwnd": 1001,
            "expected_pid": 4242,
            "expected_title": "SMH Synthetic Main Window",
            "expected_class": "SmhMockWindow",
            "expected_bounds_px": { "x": 100, "y": 120, "width": 320, "height": 240 }
        })
    }

    #[test]
    fn executes_bounded_mouse_scroll_key_and_unicode_primitives_without_logging_text() {
        let mut backend = MockInputBackend::new(false, None);
        let sess = consented_session;

        // mouse_move (window_relative)
        let r_move = handle_op(
            &mut backend,
            &sess,
            "mouse_move",
            &json!({ "target": target_1001(), "x": 10, "y": 20 }),
        )
        .unwrap();
        assert_eq!(r_move["screen_px"]["x"], 110);
        assert_eq!(r_move["screen_px"]["y"], 140);

        // mouse_click (screen_physical inside bounds)
        let r_click = handle_op(
            &mut backend,
            &sess,
            "mouse_click",
            &json!({
                "target": target_1001(),
                "coordinate_mode": "screen_physical",
                "x": 150,
                "y": 180,
                "button": "left",
                "clicks": 2
            }),
        )
        .unwrap();
        assert_eq!(r_click["clicks"], 2);
        assert_eq!(r_click["events_dispatched"], 5);

        // mouse_scroll
        let r_scroll = handle_op(
            &mut backend,
            &sess,
            "mouse_scroll",
            &json!({ "target": target_1001(), "x": 10, "y": 10, "delta_y": -120 }),
        )
        .unwrap();
        assert_eq!(r_scroll["delta_y"], -120);

        // key_press with modifiers
        let r_key = handle_op(
            &mut backend,
            &sess,
            "key_press",
            &json!({ "target": target_1001(), "key": "a", "modifiers": ["ctrl"], "repeat": 2 }),
        )
        .unwrap();
        assert_eq!(r_key["events_dispatched"], 6);

        // type_text with Unicode; response MUST NOT contain raw text!
        let secret = "SuperSecret_日本語_123";
        let r_text = handle_op(
            &mut backend,
            &sess,
            "type_text",
            &json!({ "target": target_1001(), "text": secret }),
        )
        .unwrap();
        assert_eq!(r_text["chars_typed"], secret.chars().count());
        assert!(!r_text.to_string().contains("SuperSecret"));
    }

    #[test]
    fn enforces_consent_stop_target_fencing_bounds_and_blocked_shortcuts() {
        let mut backend = MockInputBackend::new(false, None);

        // Missing consent -> denied
        let no_consent = || LocalOperatorSession {
            consent_granted: false,
            ..consented_session()
        };
        assert!(handle_op(
            &mut backend,
            &no_consent,
            "mouse_move",
            &json!({ "target": target_1001(), "x": 5, "y": 5 }),
        )
        .unwrap_err()
        .contains("consent"));

        // Stop switch engaged -> denied
        let stopped = || LocalOperatorSession {
            stop_engaged: true,
            ..consented_session()
        };
        assert!(handle_op(
            &mut backend,
            &stopped,
            "mouse_move",
            &json!({ "target": target_1001(), "x": 5, "y": 5 }),
        )
        .unwrap_err()
        .contains("stopped"));

        // Background, minimized, hidden, elevated, stale bounds, and locked desktop -> all denied
        let sess = consented_session;
        assert!(handle_op(
            &mut backend,
            &sess,
            "mouse_move",
            &json!({ "target": { "hwnd": 1002, "expected_pid": 4343 }, "x": 5, "y": 5 }),
        )
        .unwrap_err()
        .contains("foreground"));
        assert!(handle_op(
            &mut backend,
            &sess,
            "mouse_move",
            &json!({ "target": { "hwnd": 1003, "expected_pid": 4444 }, "x": 0, "y": 0 }),
        )
        .unwrap_err()
        .contains("minimized"));
        assert!(handle_op(
            &mut backend,
            &sess,
            "mouse_move",
            &json!({ "target": { "hwnd": 1006, "expected_pid": 4747 }, "x": 5, "y": 5 }),
        )
        .unwrap_err()
        .contains("hidden"));
        assert!(handle_op(
            &mut backend,
            &sess,
            "mouse_move",
            &json!({ "target": { "hwnd": 1008, "expected_pid": 4949 }, "x": 5, "y": 5 }),
        )
        .unwrap_err()
        .contains("elevated"));
        assert!(handle_op(
            &mut backend,
            &sess,
            "mouse_move",
            &json!({
                "target": {
                    "hwnd": 1001,
                    "expected_pid": 4242,
                    "expected_bounds_px": { "x": 999, "y": 120, "width": 320, "height": 240 }
                },
                "x": 5,
                "y": 5
            }),
        )
        .unwrap_err()
        .contains("bounds changed"));

        let mut locked = MockInputBackend::new(true, None);
        assert!(handle_op(
            &mut locked,
            &sess,
            "mouse_move",
            &json!({ "target": target_1001(), "x": 5, "y": 5 }),
        )
        .unwrap_err()
        .contains("secure desktop"));

        // Out-of-bounds coordinates, excessive text, scroll, repeat, duration, blocked shortcuts
        assert!(handle_op(
            &mut backend,
            &sess,
            "mouse_move",
            &json!({ "target": target_1001(), "x": 500, "y": 5 }),
        )
        .unwrap_err()
        .contains("outside target window bounds"));
        assert!(handle_op(
            &mut backend,
            &sess,
            "type_text",
            &json!({ "target": target_1001(), "text": "a".repeat(MAX_TEXT_CHARS + 1) }),
        )
        .unwrap_err()
        .contains("exceeds maximum"));
        assert!(handle_op(
            &mut backend,
            &sess,
            "mouse_scroll",
            &json!({ "target": target_1001(), "x": 5, "y": 5, "delta_y": 5000 }),
        )
        .unwrap_err()
        .contains("scroll delta"));
        assert!(handle_op(
            &mut backend,
            &sess,
            "key_press",
            &json!({ "target": target_1001(), "key": "delete", "modifiers": ["ctrl", "alt"] }),
        )
        .unwrap_err()
        .contains("Ctrl+Alt+Delete"));
        assert!(handle_op(
            &mut backend,
            &sess,
            "key_press",
            &json!({ "target": target_1001(), "key": "l", "modifiers": ["win"] }),
        )
        .unwrap_err()
        .contains("Win"));
    }

    #[test]
    fn releases_held_keys_and_buttons_in_reverse_order_on_mid_operation_failure() {
        let sess = consented_session;

        // Fail after 2 down events during Ctrl+Shift+A: Ctrl down (1), Shift down (2), A down (FAIL!)
        // Must emit Shift up then Ctrl up!
        let mut backend_keys = MockInputBackend::new(false, Some(2));
        let err = handle_op(
            &mut backend_keys,
            &sess,
            "key_press",
            &json!({ "target": target_1001(), "key": "a", "modifiers": ["ctrl", "shift"] }),
        )
        .unwrap_err();
        assert!(err.contains("released_holds=2"), "err={err}");
        assert_eq!(
            backend_keys.events,
            vec![
                MockEvent::Key {
                    vk: 0x11,
                    down: true
                }, // Ctrl down
                MockEvent::Key {
                    vk: 0x10,
                    down: true
                }, // Shift down
                MockEvent::Key {
                    vk: 0x10,
                    down: false
                }, // Shift up (released!)
                MockEvent::Key {
                    vk: 0x11,
                    down: false
                }, // Ctrl up (released!)
            ]
        );

        // Fail during mouse_click after move (1) + left down (2) -> second click fails or release runs:
        // Simulate fail after 2 events (move=1, left_down=2 -> fail on next down during double-click,
        // or test HoldTracker directly with active button).
        let mut backend_btn = MockInputBackend::new(false, None);
        let mut tracker = HoldTracker::new();
        backend_btn
            .send_mouse_button(MouseButton::Left, true)
            .unwrap();
        tracker.push(ActiveHold::MouseButton(MouseButton::Left));
        assert_eq!(tracker.held_count(), 1);
        assert_eq!(tracker.release_all(&mut backend_btn), 1);
        assert_eq!(tracker.held_count(), 0);
        assert_eq!(
            backend_btn.events.last(),
            Some(&MockEvent::MouseButton {
                button: MouseButton::Left,
                down: false
            })
        );
    }

    #[test]
    fn native_win32_backend_is_gated_by_default() {
        let mut native = win32::RealWindowsInputBackend::new(false);
        assert!(native.is_native_gated());
        assert!(!native.is_mock());
        assert!(native.send_mouse_move(10, 10).is_err());
        assert!(native.send_key(0x41, true).is_err());
        assert!(native.send_unicode_char_tap('A').is_err());
    }

    #[test]
    fn type_text_atomic_unicode_ordering_surrogates_pacing_and_mid_op_stop() {
        // 1. Exact UTF-16 down/up ordering for ASCII, BMP accented, CJK, and non-BMP surrogate pair
        assert_eq!(
            policy::unicode_tap_utf16_sequence('A'),
            vec![(0x0041, true), (0x0041, false)]
        );
        assert_eq!(
            policy::unicode_tap_utf16_sequence('é'),
            vec![(0x00E9, true), (0x00E9, false)]
        );
        assert_eq!(
            policy::unicode_tap_utf16_sequence('日'),
            vec![(0x65E5, true), (0x65E5, false)]
        );
        // U+1F600 (😀) -> UTF-16 surrogate pair [0xD83D, 0xDE00]
        assert_eq!(
            policy::unicode_tap_utf16_sequence('😀'),
            vec![
                (0xD83D, true),
                (0xD83D, false),
                (0xDE00, true),
                (0xDE00, false),
            ]
        );

        // 2. Native vs mock pacing resolution & upper bound enforcement
        assert_eq!(
            resolve_type_text_delay_ms(None, false).unwrap(),
            DEFAULT_NATIVE_TYPE_DELAY_MS
        );
        assert_eq!(
            resolve_type_text_delay_ms(Some(0), false).unwrap(),
            MIN_NATIVE_TYPE_DELAY_MS
        );
        assert_eq!(
            resolve_type_text_delay_ms(Some(3), false).unwrap(),
            MIN_NATIVE_TYPE_DELAY_MS
        );
        assert_eq!(resolve_type_text_delay_ms(Some(20), false).unwrap(), 20);
        assert_eq!(resolve_type_text_delay_ms(None, true).unwrap(), 0);
        assert_eq!(resolve_type_text_delay_ms(Some(0), true).unwrap(), 0);
        assert_eq!(resolve_type_text_delay_ms(Some(15), true).unwrap(), 15);
        assert!(resolve_type_text_delay_ms(Some(MAX_DELAY_MS + 1), false).is_err());

        // 3. End-to-end mock type_text with BMP + surrogate pair: exact event count, strict down/up pairing, zero text leakage
        let mut backend = MockInputBackend::new(false, None);
        let sess = consented_session;
        let sample = "SMH café 😀"; // 9 BMP chars (18 events) + 1 surrogate pair (4 events) = 22 events
        let res = handle_op(
            &mut backend,
            &sess,
            "type_text",
            &json!({ "target": target_1001(), "text": sample }),
        )
        .unwrap();
        assert_eq!(res["chars_typed"], 10);
        assert_eq!(res["events_dispatched"], 22);
        assert_eq!(res["delay_ms"], 0);
        assert!(!res.to_string().contains("café"));
        assert!(!res.to_string().contains("😀"));
        assert_eq!(backend.events.len(), 22);
        for (i, ev) in backend.events.iter().enumerate() {
            assert_eq!(
                *ev,
                MockEvent::Unicode { down: i % 2 == 0 },
                "event {i} out of down/up order"
            );
        }

        // 4. Surrogate-pair event budget enforcement (129 non-BMP chars = 516 events > 512)
        let too_many_surrogates: String = "😀".repeat(129);
        let err = handle_op(
            &mut backend,
            &sess,
            "type_text",
            &json!({ "target": target_1001(), "text": too_many_surrogates }),
        )
        .unwrap_err();
        assert!(err.contains("event budget"), "err={err}");
        assert!(!err.contains('😀'));

        // 5. Mid-operation emergency stop halts before remaining characters
        let mut stop_backend = MockInputBackend::new(false, None);
        let calls = std::cell::Cell::new(0usize);
        let stop_mid = || {
            let n = calls.get();
            calls.set(n + 1);
            LocalOperatorSession {
                // First call is pre-loop check (0), second is char 0 (1), third is char 1 (2) -> stop!
                stop_engaged: n >= 2,
                ..consented_session()
            }
        };
        let err = handle_op(
            &mut stop_backend,
            &stop_mid,
            "type_text",
            &json!({ "target": target_1001(), "text": "abc" }),
        )
        .unwrap_err();
        assert!(err.contains("stopped"), "err={err}");
        assert_eq!(stop_backend.events.len(), 2); // Only first char ('a') dispatched cleanly as [down, up]
    }

    #[test]
    fn unicode_partial_sendinput_releases_only_unmatched_prefix_downs_without_leaking_text() {
        // BMP character ('é' = 0x00E9): seq = [(0x00E9, true), (0x00E9, false)]
        let bmp = policy::unicode_tap_utf16_sequence('é');
        assert_eq!(
            policy::unmatched_unicode_downs_for_prefix(&bmp, 0),
            Vec::<u16>::new()
        );
        assert_eq!(
            policy::unmatched_unicode_downs_for_prefix(&bmp, 1),
            vec![0x00E9]
        );
        assert_eq!(
            policy::unmatched_unicode_downs_for_prefix(&bmp, 2),
            Vec::<u16>::new()
        );

        // Surrogate pair ('😀' = [0xD83D, 0xDE00]):
        // seq = [(0xD83D, true), (0xD83D, false), (0xDE00, true), (0xDE00, false)]
        let sur = policy::unicode_tap_utf16_sequence('😀');
        assert_eq!(
            policy::unmatched_unicode_downs_for_prefix(&sur, 0),
            Vec::<u16>::new()
        );
        assert_eq!(
            policy::unmatched_unicode_downs_for_prefix(&sur, 1),
            vec![0xD83D]
        );
        assert_eq!(
            policy::unmatched_unicode_downs_for_prefix(&sur, 2),
            Vec::<u16>::new()
        );
        assert_eq!(
            policy::unmatched_unicode_downs_for_prefix(&sur, 3),
            vec![0xDE00]
        );
        assert_eq!(
            policy::unmatched_unicode_downs_for_prefix(&sur, 4),
            Vec::<u16>::new()
        );

        // Case 1: Full insertion (BMP & surrogate) -> Ok(len), single call, no release batch
        let mut calls = Vec::new();
        let ok_bmp = policy::dispatch_unicode_tap_with_release(&bmp, |b| {
            calls.push(b.to_vec());
            b.len()
        })
        .unwrap();
        assert_eq!(ok_bmp, 2);
        assert_eq!(calls.len(), 1);

        let mut sur_calls = Vec::new();
        let ok_sur = policy::dispatch_unicode_tap_with_release(&sur, |b| {
            sur_calls.push(b.to_vec());
            b.len()
        })
        .unwrap();
        assert_eq!(ok_sur, 4);
        assert_eq!(sur_calls.len(), 1);

        // Case 2: Zero insertion (sent=0) -> Err, NO release call attempted
        let mut zero_calls = Vec::new();
        let err_zero = policy::dispatch_unicode_tap_with_release(&bmp, |b| {
            zero_calls.push(b.to_vec());
            0
        })
        .unwrap_err();
        assert_eq!(zero_calls.len(), 1);
        assert!(err_zero.contains("inserted 0/2"), "err={err_zero}");
        assert!(err_zero.contains("release_attempted=0"), "err={err_zero}");
        assert!(!err_zero.contains('é') && !err_zero.contains("00E9"));

        // Case 3: Partial BMP insertion (sent=1) -> exactly 1 KEYUP-only release of 0x00E9
        let mut bmp_partial_calls = Vec::new();
        let err_bmp = policy::dispatch_unicode_tap_with_release(&bmp, |b| {
            bmp_partial_calls.push(b.to_vec());
            if bmp_partial_calls.len() == 1 {
                1
            } else {
                b.len()
            }
        })
        .unwrap_err();
        assert_eq!(bmp_partial_calls.len(), 2);
        assert_eq!(bmp_partial_calls[1], vec![(0x00E9, false)]);
        assert!(err_bmp.contains("inserted 1/2"), "err={err_bmp}");
        assert!(
            err_bmp.contains("release_attempted=1; release_sent=1"),
            "err={err_bmp}"
        );
        assert!(!err_bmp.contains('é') && !err_bmp.contains("00E9"));

        // Case 4: Partial surrogate insertions: sent=1 -> release 0xD83D only; sent=2 -> no release; sent=3 -> release 0xDE00 only
        let mut sur1_calls = Vec::new();
        let err_sur1 = policy::dispatch_unicode_tap_with_release(&sur, |b| {
            sur1_calls.push(b.to_vec());
            if sur1_calls.len() == 1 {
                1
            } else {
                b.len()
            }
        })
        .unwrap_err();
        assert_eq!(sur1_calls.len(), 2);
        assert_eq!(sur1_calls[1], vec![(0xD83D, false)]);
        assert!(
            err_sur1.contains("inserted 1/4; release_attempted=1; release_sent=1"),
            "err={err_sur1}"
        );
        assert!(!err_sur1.contains('😀') && !err_sur1.contains("D83D"));

        let mut sur2_calls = Vec::new();
        let err_sur2 = policy::dispatch_unicode_tap_with_release(&sur, |b| {
            sur2_calls.push(b.to_vec());
            2
        })
        .unwrap_err();
        assert_eq!(sur2_calls.len(), 1); // high surrogate already released, low never pressed
        assert!(
            err_sur2.contains("inserted 2/4; release_attempted=0; release_sent=0"),
            "err={err_sur2}"
        );

        let mut sur3_calls = Vec::new();
        let err_sur3 = policy::dispatch_unicode_tap_with_release(&sur, |b| {
            sur3_calls.push(b.to_vec());
            if sur3_calls.len() == 1 {
                3
            } else {
                b.len()
            }
        })
        .unwrap_err();
        assert_eq!(sur3_calls.len(), 2);
        assert_eq!(sur3_calls[1], vec![(0xDE00, false)]);
        assert!(
            err_sur3.contains("inserted 3/4; release_attempted=1; release_sent=1"),
            "err={err_sur3}"
        );
        assert!(!err_sur3.contains('😀') && !err_sur3.contains("DE00"));

        // Case 5: Release failure (partial insert sent=1, then KEYUP release returns 0) -> single bounded attempt, fails closed
        let mut rel_fail_calls = Vec::new();
        let err_rel_fail = policy::dispatch_unicode_tap_with_release(&bmp, |b| {
            rel_fail_calls.push(b.to_vec());
            if rel_fail_calls.len() == 1 {
                1
            } else {
                0
            }
        })
        .unwrap_err();
        assert_eq!(rel_fail_calls.len(), 2);
        assert!(rel_fail_calls[1].iter().all(|&(_, down)| !down)); // strictly KEYUP-only
        assert!(
            err_rel_fail.contains("inserted 1/2; release_attempted=1; release_sent=0"),
            "err={err_rel_fail}"
        );
        assert!(!err_rel_fail.contains('é'));
    }

    #[test]
    fn rejects_extreme_scroll_deltas_including_i64_min_without_overflow() {
        let mut backend = MockInputBackend::new(false, None);
        let sess = consented_session;
        for extreme in [i64::MIN, i64::MAX, i32::MIN as i64, i32::MAX as i64] {
            let err_x = handle_op(
                &mut backend,
                &sess,
                "mouse_scroll",
                &json!({ "target": target_1001(), "x": 10, "y": 10, "delta_x": extreme }),
            )
            .unwrap_err();
            assert!(
                err_x.contains("scroll delta"),
                "extreme={extreme} err={err_x}"
            );

            let err_y = handle_op(
                &mut backend,
                &sess,
                "mouse_scroll",
                &json!({ "target": target_1001(), "x": 10, "y": 10, "delta_y": extreme }),
            )
            .unwrap_err();
            assert!(
                err_y.contains("scroll delta"),
                "extreme={extreme} err={err_y}"
            );
        }
    }

    #[test]
    fn fails_closed_on_missing_malformed_expired_or_inaccessible_native_session_controls() {
        let tmp_dir = std::env::temp_dir();
        let stop_path = tmp_dir.join(format!("smh-unit-stop-{}.flag", std::process::id()));
        let _ = std::fs::remove_file(&stop_path);
        let stop_str = stop_path.to_string_lossy().to_string();
        let now = 1_700_000_000u64;
        let valid_exp = (now + 300).to_string();
        let target: TargetWindowSpec = serde_json::from_value(target_1001()).unwrap();

        // 1. Valid native session passes
        let valid = LocalOperatorSession::from_raw(
            Some("1"),
            None,
            Some(&stop_str),
            Some(&valid_exp),
            Some("1001"),
            Some("4242"),
            Some("1"),
            now,
        );
        assert!(valid.validate_native_session_controls().is_ok());
        assert!(valid.check_authorized_for_target(&target, true).is_ok());

        // 2. Malformed values fail closed even when require_native_session == false
        for (label, s) in [
            (
                "malformed_expires",
                LocalOperatorSession::from_raw(
                    Some("1"),
                    None,
                    Some(&stop_str),
                    Some("not-a-number"),
                    Some("1001"),
                    Some("4242"),
                    Some("0"),
                    now,
                ),
            ),
            (
                "zero_hwnd",
                LocalOperatorSession::from_raw(
                    Some("1"),
                    None,
                    Some(&stop_str),
                    Some(&valid_exp),
                    Some("0"),
                    Some("4242"),
                    Some("0"),
                    now,
                ),
            ),
            (
                "malformed_pid",
                LocalOperatorSession::from_raw(
                    Some("1"),
                    None,
                    Some(&stop_str),
                    Some(&valid_exp),
                    Some("1001"),
                    Some("abc"),
                    Some("0"),
                    now,
                ),
            ),
            (
                "malformed_consent",
                LocalOperatorSession::from_raw(
                    Some("yes"),
                    None,
                    Some(&stop_str),
                    Some(&valid_exp),
                    Some("1001"),
                    Some("4242"),
                    Some("0"),
                    now,
                ),
            ),
            (
                "stop_file_is_dir",
                LocalOperatorSession::from_raw(
                    Some("1"),
                    None,
                    Some(&tmp_dir.to_string_lossy()),
                    Some(&valid_exp),
                    Some("1001"),
                    Some("4242"),
                    Some("1"),
                    now,
                ),
            ),
            (
                "stop_file_missing_parent",
                LocalOperatorSession::from_raw(
                    Some("1"),
                    None,
                    Some("/nonexistent-smh-dir-xyz-999/stop.flag"),
                    Some(&valid_exp),
                    Some("1001"),
                    Some("4242"),
                    Some("1"),
                    now,
                ),
            ),
        ] {
            let err = s.check_authorized_for_target(&target, false).unwrap_err();
            assert!(
                err.contains("invalid local operator session configuration"),
                "{label}: {err}"
            );
        }

        // 3. Missing required native controls (missing pin, missing expiry, too-far expiry, missing stop file)
        let missing_pid = LocalOperatorSession::from_raw(
            Some("1"),
            None,
            Some(&stop_str),
            Some(&valid_exp),
            Some("1001"),
            None,
            Some("1"),
            now,
        );
        assert!(missing_pid
            .check_authorized_for_target(&target, true)
            .unwrap_err()
            .contains("BOTH nonzero"));

        let missing_expiry = LocalOperatorSession::from_raw(
            Some("1"),
            None,
            Some(&stop_str),
            None,
            Some("1001"),
            Some("4242"),
            Some("1"),
            now,
        );
        assert!(missing_expiry
            .check_authorized_for_target(&target, true)
            .unwrap_err()
            .contains("SMH_GUI_INPUT_EXPIRES_AT"));

        let too_far = (now + MAX_NATIVE_SESSION_SECS + 60).to_string();
        let excessive_expiry = LocalOperatorSession::from_raw(
            Some("1"),
            None,
            Some(&stop_str),
            Some(&too_far),
            Some("1001"),
            Some("4242"),
            Some("1"),
            now,
        );
        assert!(excessive_expiry
            .check_authorized_for_target(&target, true)
            .unwrap_err()
            .contains("maximum native session horizon"));

        let missing_stop = LocalOperatorSession::from_raw(
            Some("1"),
            None,
            None,
            Some(&valid_exp),
            Some("1001"),
            Some("4242"),
            Some("1"),
            now,
        );
        assert!(missing_stop
            .check_authorized_for_target(&target, true)
            .unwrap_err()
            .contains("SMH_GUI_INPUT_STOP_FILE"));

        // 4. Expired session and active stop file both deny immediately
        let expired = LocalOperatorSession::from_raw(
            Some("1"),
            None,
            Some(&stop_str),
            Some(&now.to_string()),
            Some("1001"),
            Some("4242"),
            Some("1"),
            now,
        );
        assert!(expired
            .check_authorized_for_target(&target, true)
            .unwrap_err()
            .contains("expired"));

        std::fs::write(&stop_path, b"stop").unwrap();
        let stopped = LocalOperatorSession::from_raw(
            Some("1"),
            None,
            Some(&stop_str),
            Some(&valid_exp),
            Some("1001"),
            Some("4242"),
            Some("1"),
            now,
        );
        let _ = std::fs::remove_file(&stop_path);
        assert!(stopped
            .check_authorized_for_target(&target, true)
            .unwrap_err()
            .contains("stopped"));
    }

    #[test]
    fn fails_closed_on_occluding_hit_target_moved_cursor_and_changed_geometry() {
        let sess = consented_session;

        // 1. Occluding window from another HWND/PID under cursor -> denied for click & scroll
        let mut occluded = MockInputBackend::new(false, None);
        occluded.occluding_hit_target = Some((9999, 8888));
        assert!(handle_op(
            &mut occluded,
            &sess,
            "mouse_click",
            &json!({ "target": target_1001(), "x": 20, "y": 20 }),
        )
        .unwrap_err()
        .contains("occluded"));
        assert!(handle_op(
            &mut occluded,
            &sess,
            "mouse_scroll",
            &json!({ "target": target_1001(), "x": 20, "y": 20, "delta_y": 120 }),
        )
        .unwrap_err()
        .contains("occluded"));

        // 2. Permitted child HWND belonging to the same pinned PID -> allowed!
        let mut child_ok = MockInputBackend::new(false, None);
        child_ok.occluding_hit_target = Some((10011, 4242));
        child_ok.permitted_child_hwnd = Some(10011);
        assert!(handle_op(
            &mut child_ok,
            &sess,
            "mouse_click",
            &json!({ "target": target_1001(), "x": 20, "y": 20 }),
        )
        .is_ok());

        // 3. Cursor moved elsewhere right before click/scroll -> denied
        let mut moved_cursor = MockInputBackend::new(false, None);
        moved_cursor.override_cursor_pos = Some((250, 250));
        assert!(handle_op(
            &mut moved_cursor,
            &sess,
            "mouse_click",
            &json!({ "target": target_1001(), "x": 20, "y": 20 }),
        )
        .unwrap_err()
        .contains("actual cursor position"));
        assert!(handle_op(
            &mut moved_cursor,
            &sess,
            "mouse_scroll",
            &json!({ "target": target_1001(), "x": 20, "y": 20, "delta_y": -120 }),
        )
        .unwrap_err()
        .contains("actual cursor position"));

        // 4. Target window geometry shifts after mouse_move before click/scroll -> denied
        let mut shifted = MockInputBackend::new(false, None);
        shifted.shift_bounds_after_move = Some((30, 0));
        assert!(handle_op(
            &mut shifted,
            &sess,
            "mouse_click",
            &json!({ "target": { "hwnd": 1001, "expected_pid": 4242 }, "x": 20, "y": 20 }),
        )
        .unwrap_err()
        .contains("geometry changed"));
    }

    #[test]
    fn expires_file_supports_live_local_renewal_and_fails_closed() {
        let now = 1_750_000_000u64;
        let tmp = std::env::temp_dir();
        let pid = std::process::id();
        let stop_path = tmp.join(format!("smh-gui-input-lease-stop-{pid}.flag"));
        let lease_path = tmp.join(format!("smh-gui-input-lease-{pid}.txt"));
        let _ = std::fs::remove_file(&stop_path);
        let _ = std::fs::remove_file(&lease_path);
        let stop_str = stop_path.to_string_lossy().to_string();
        let lease_str = lease_path.to_string_lossy().to_string();
        let target = TargetWindowSpec {
            hwnd: 1001,
            expected_pid: 4242,
            expected_title: None,
            expected_class: None,
            expected_bounds_px: None,
        };

        // 1. Missing lease file fails closed even if env SMH_GUI_INPUT_EXPIRES_AT is valid
        let env_valid = (now + 600).to_string();
        let missing = LocalOperatorSession::from_raw_with_expires_file(
            Some("1"),
            None,
            Some(&stop_str),
            Some(&env_valid),
            Some(&lease_str),
            Some("1001"),
            Some("4242"),
            Some("1"),
            now,
        );
        assert!(missing
            .check_authorized_for_target(&target, true)
            .unwrap_err()
            .contains("SMH_GUI_INPUT_EXPIRES_FILE"));

        // 2. Valid 30-minute lease file (MAX_NATIVE_SESSION_SECS = 1800s) is accepted
        std::fs::write(&lease_path, format!("{}\n", now + MAX_NATIVE_SESSION_SECS)).unwrap();
        let active = LocalOperatorSession::from_raw_with_expires_file(
            Some("1"),
            None,
            Some(&stop_str),
            None,
            Some(&lease_str),
            Some("1001"),
            Some("4242"),
            Some("1"),
            now,
        );
        assert!(active.check_authorized_for_target(&target, true).is_ok());
        assert_eq!(active.remaining_secs(), Some(MAX_NATIVE_SESSION_SECS));

        // 3. Local renewal extends expiry without restarting process
        let later = now + 1_200;
        std::fs::write(&lease_path, format!("{}\n", later + MAX_NATIVE_SESSION_SECS)).unwrap();
        let renewed = LocalOperatorSession::from_raw_with_expires_file(
            Some("1"),
            None,
            Some(&stop_str),
            None,
            Some(&lease_str),
            Some("1001"),
            Some("4242"),
            Some("1"),
            later,
        );
        assert!(renewed.check_authorized_for_target(&target, true).is_ok());
        assert_eq!(renewed.remaining_secs(), Some(MAX_NATIVE_SESSION_SECS));

        // 4. Lease exceeding MAX_NATIVE_SESSION_SECS fails closed
        std::fs::write(
            &lease_path,
            format!("{}\n", now + MAX_NATIVE_SESSION_SECS + 1),
        )
        .unwrap();
        let too_far = LocalOperatorSession::from_raw_with_expires_file(
            Some("1"),
            None,
            Some(&stop_str),
            None,
            Some(&lease_str),
            Some("1001"),
            Some("4242"),
            Some("1"),
            now,
        );
        assert!(too_far
            .check_authorized_for_target(&target, true)
            .unwrap_err()
            .contains("maximum native session horizon"));

        // 5. Malformed or expired lease file fails closed
        std::fs::write(&lease_path, b"not-a-timestamp\n").unwrap();
        let malformed = LocalOperatorSession::from_raw_with_expires_file(
            Some("1"),
            None,
            Some(&stop_str),
            None,
            Some(&lease_str),
            Some("1001"),
            Some("4242"),
            Some("1"),
            now,
        );
        assert!(malformed
            .check_authorized_for_target(&target, true)
            .unwrap_err()
            .contains("malformed or zero SMH_GUI_INPUT_EXPIRES_FILE"));

        std::fs::write(&lease_path, format!("{now}\n")).unwrap();
        let expired = LocalOperatorSession::from_raw_with_expires_file(
            Some("1"),
            None,
            Some(&stop_str),
            None,
            Some(&lease_str),
            Some("1001"),
            Some("4242"),
            Some("1"),
            now,
        );
        assert!(expired
            .check_authorized_for_target(&target, true)
            .unwrap_err()
            .contains("expired"));

        // 6. Deleting lease file revokes native input immediately
        let _ = std::fs::remove_file(&lease_path);
        let revoked = LocalOperatorSession::from_raw_with_expires_file(
            Some("1"),
            None,
            Some(&stop_str),
            None,
            Some(&lease_str),
            Some("1001"),
            Some("4242"),
            Some("1"),
            now,
        );
        assert!(revoked
            .check_authorized_for_target(&target, true)
            .unwrap_err()
            .contains("SMH_GUI_INPUT_EXPIRES_FILE"));
    }

    #[test]
    fn desktop_scope_policy_validation_and_malformed_scope_fail_closed() {
        let now = 1_700_000_000u64;
        let stop_path = std::env::temp_dir().join("smh-test-desktop-scope-stop.flag");
        let _ = std::fs::remove_file(&stop_path);
        let stop_str = stop_path.to_string_lossy().to_string();
        let future = (now + 600).to_string();

        // Desktop scope does NOT require allowed_hwnd/allowed_pid, but still requires consent,
        // stop file, and finite future expiry.
        let desktop_ok = LocalOperatorSession::from_raw_with_scope(
            Some("desktop"),
            Some("1"),
            None,
            Some(&stop_str),
            Some(&future),
            None,
            None,
            None,
            Some("1"),
            now,
        );
        assert_eq!(desktop_ok.scope, SessionScope::Desktop);
        assert!(desktop_ok.validate_native_session_controls().is_ok());
        assert!(desktop_ok.check_authorized_for_desktop(true).is_ok());

        // Window scope still requires BOTH allowed_hwnd and allowed_pid.
        let window_missing_pin = LocalOperatorSession::from_raw_with_scope(
            Some("window"),
            Some("1"),
            None,
            Some(&stop_str),
            Some(&future),
            None,
            None,
            None,
            Some("1"),
            now,
        );
        assert_eq!(window_missing_pin.scope, SessionScope::Window);
        assert!(window_missing_pin
            .validate_native_session_controls()
            .unwrap_err()
            .contains("ALLOWED_HWND"));

        // Malformed scope fails closed.
        let bad_scope = LocalOperatorSession::from_raw_with_scope(
            Some("everything"),
            Some("1"),
            None,
            Some(&stop_str),
            Some(&future),
            None,
            None,
            None,
            Some("1"),
            now,
        );
        assert!(bad_scope
            .validate_native_session_controls()
            .unwrap_err()
            .contains("malformed SMH_GUI_INPUT_SCOPE"));

        // Stop and expiry still block desktop mode immediately.
        let desktop_stopped = LocalOperatorSession::from_raw_with_scope(
            Some("desktop"),
            Some("1"),
            Some("1"),
            Some(&stop_str),
            Some(&future),
            None,
            None,
            None,
            Some("1"),
            now,
        );
        assert!(desktop_stopped
            .check_authorized_for_desktop(true)
            .unwrap_err()
            .contains("emergency stop"));

        let past = (now - 10).to_string();
        let desktop_expired = LocalOperatorSession::from_raw_with_scope(
            Some("desktop"),
            Some("1"),
            None,
            Some(&stop_str),
            Some(&past),
            None,
            None,
            None,
            Some("1"),
            now,
        );
        assert!(desktop_expired
            .check_authorized_for_desktop(true)
            .unwrap_err()
            .contains("expired"));
    }

    #[test]
    fn desktop_mode_multi_monitor_negative_coordinates_pointer_keyboard_and_focus() {
        let mut backend = MockInputBackend::new(false, None);
        let win_sess = consented_session;
        let desk_sess = consented_desktop_session;

        // Omitting target in window scope is denied.
        assert!(handle_op(
            &mut backend,
            &win_sess,
            "mouse_move",
            &json!({ "x": 100, "y": 100 }),
        )
        .unwrap_err()
        .contains("desktop session scope"));

        // session_status reports desktop scope and virtual_desktop_bounds_px (including negative origin).
        let st = handle_op(&mut backend, &desk_sess, "session_status", &json!({})).unwrap();
        assert_eq!(st["scope"], "desktop");
        assert_eq!(st["virtual_desktop_bounds_px"]["x"], -1920);
        assert_eq!(st["virtual_desktop_bounds_px"]["y"], -200);

        // Negative-origin multi-monitor mouse_move, mouse_click, mouse_scroll without target.
        let r_move = handle_op(
            &mut backend,
            &desk_sess,
            "mouse_move",
            &json!({ "x": -1500, "y": -50 }),
        )
        .unwrap();
        assert_eq!(r_move["screen_px"]["x"], -1500);
        assert_eq!(r_move["screen_px"]["y"], -50);

        let r_click = handle_op(
            &mut backend,
            &desk_sess,
            "mouse_click",
            &json!({ "x": -1200, "y": 300, "button": "left", "clicks": 1 }),
        )
        .unwrap();
        assert_eq!(r_click["screen_px"]["x"], -1200);
        assert_eq!(r_click["events_dispatched"], 3);

        let r_scroll = handle_op(
            &mut backend,
            &desk_sess,
            "mouse_scroll",
            &json!({ "x": -1200, "y": 300, "delta_y": -120 }),
        )
        .unwrap();
        assert_eq!(r_scroll["delta_y"], -120);

        // Out-of-virtual-desktop coordinates fail closed.
        assert!(handle_op(
            &mut backend,
            &desk_sess,
            "mouse_move",
            &json!({ "x": -5000, "y": 0 }),
        )
        .unwrap_err()
        .contains("outside virtual desktop bounds"));

        // Alt+Tab and Alt+F4 are allowed in Desktop scope, while Ctrl+Alt+Delete and Win stay blocked.
        assert!(handle_op(
            &mut backend,
            &desk_sess,
            "key_press",
            &json!({ "key": "tab", "modifiers": ["alt"] }),
        )
        .is_ok());
        assert!(handle_op(
            &mut backend,
            &desk_sess,
            "key_press",
            &json!({ "key": "f4", "modifiers": ["alt"] }),
        )
        .is_ok());
        assert!(handle_op(
            &mut backend,
            &desk_sess,
            "key_press",
            &json!({ "key": "delete", "modifiers": ["ctrl", "alt"] }),
        )
        .unwrap_err()
        .contains("blocked"));
        assert!(handle_op(
            &mut backend,
            &desk_sess,
            "key_press",
            &json!({ "key": "l", "modifiers": ["win"] }),
        )
        .unwrap_err()
        .contains("blocked"));

        // focus_window switches foreground to another ordinary window (1002), then type_text without target succeeds.
        let r_focus = handle_op(
            &mut backend,
            &desk_sess,
            "focus_window",
            &json!({ "hwnd": 1002, "expected_pid": 4343 }),
        )
        .unwrap();
        assert_eq!(r_focus["hwnd"], 1002);
        assert_eq!(r_focus["pid"], 4343);

        let r_type = handle_op(
            &mut backend,
            &desk_sess,
            "type_text",
            &json!({ "text": "ok" }),
        )
        .unwrap();
        assert_eq!(r_type["hwnd"], 1002);
        assert_eq!(r_type["chars_typed"], 2);

        // focus_window rejects elevated window (1008).
        assert!(handle_op(
            &mut backend,
            &desk_sess,
            "focus_window",
            &json!({ "hwnd": 1008 }),
        )
        .unwrap_err()
        .contains("elevated"));

        // Elevated foreground window blocks desktop keyboard input.
        for w in &mut backend.windows {
            w.is_foreground = w.hwnd == 1008;
        }
        assert!(handle_op(
            &mut backend,
            &desk_sess,
            "type_text",
            &json!({ "text": "blocked" }),
        )
        .unwrap_err()
        .contains("elevated"));
    }

    #[test]
    fn mouse_drag_supports_two_point_and_multipath_negative_coords_and_releases_on_error() {
        // 1. Desktop multi-point path with negative monitor origins
        let mut backend = MockInputBackend::new(false, None);
        let desk_sess = consented_desktop_session;
        let r_path = handle_op(
            &mut backend,
            &desk_sess,
            "mouse_drag",
            &json!({
                "points": [
                    { "x": -1500, "y": -100 },
                    { "x": -1450, "y": -50 },
                    { "x": -1400, "y": 20 },
                    { "x": -1350, "y": 80 }
                ],
                "button": "left",
                "step_delay_ms": 0
            }),
        )
        .unwrap();
        assert_eq!(r_path["points_count"], 4);
        assert_eq!(r_path["events_dispatched"], 6);
        assert_eq!(r_path["start_px"]["x"], -1500);
        assert_eq!(r_path["end_px"]["x"], -1350);
        assert_eq!(
            backend.events,
            vec![
                MockEvent::MouseMove(-1500, -100),
                MockEvent::MouseButton {
                    button: MouseButton::Left,
                    down: true,
                },
                MockEvent::MouseMove(-1450, -50),
                MockEvent::MouseMove(-1400, 20),
                MockEvent::MouseMove(-1350, 80),
                MockEvent::MouseButton {
                    button: MouseButton::Left,
                    down: false,
                },
            ]
        );

        // 2. Single-window two-point drag (window_relative) + out-of-bounds rejection
        let mut win_backend = MockInputBackend::new(false, None);
        let win_sess = consented_session;
        let r_two = handle_op(
            &mut win_backend,
            &win_sess,
            "mouse_drag",
            &json!({
                "target": target_1001(),
                "from_x": 10,
                "from_y": 20,
                "to_x": 50,
                "to_y": 60,
                "steps": 4
            }),
        )
        .unwrap();
        assert_eq!(r_two["points_count"], 5);
        assert_eq!(r_two["start_px"]["x"], 110);
        assert_eq!(r_two["end_px"]["x"], 150);

        assert!(handle_op(
            &mut win_backend,
            &win_sess,
            "mouse_drag",
            &json!({
                "target": target_1001(),
                "from_x": 10,
                "from_y": 20,
                "to_x": 999,
                "to_y": 60
            }),
        )
        .unwrap_err()
        .contains("outside target window bounds"));

        // 3. Mid-drag emergency stop releases held button deterministically via HoldTracker
        let mut stop_backend = MockInputBackend::new(false, None);
        let calls = std::cell::Cell::new(0usize);
        let stop_mid = || {
            let n = calls.get();
            calls.set(n + 1);
            LocalOperatorSession {
                stop_engaged: n >= 3,
                ..consented_desktop_session()
            }
        };
        let err = handle_op(
            &mut stop_backend,
            &stop_mid,
            "mouse_drag",
            &json!({
                "points": [
                    { "x": 100, "y": 100 },
                    { "x": 150, "y": 150 },
                    { "x": 200, "y": 200 }
                ]
            }),
        )
        .unwrap_err();
        assert!(err.contains("stopped"), "err={err}");
        assert!(err.contains("released_holds=1"), "err={err}");
        assert_eq!(
            stop_backend.events.last(),
            Some(&MockEvent::MouseButton {
                button: MouseButton::Left,
                down: false,
            })
        );
    }

    fn desktop_consented_session() -> LocalOperatorSession {
        let mut s = consented_session();
        s.scope = SessionScope::Desktop;
        s.allowed_hwnd = None;
        s.allowed_pid = None;
        s
    }

    #[test]
    fn clipboard_unicode_multiline_roundtrip_and_policy_guards() {
        let mut backend = MockInputBackend::new(false, None);
        let desk_sess = || desktop_consented_session();

        // session_status advertises max_clipboard_bytes bound.
        let st = handle_op(&mut backend, &desk_sess, "session_status", &json!({})).unwrap();
        assert_eq!(st["bounds"]["max_clipboard_bytes"], MAX_CLIPBOARD_BYTES);

        // Empty clipboard returns has_text=false, text=null.
        let empty = handle_op(&mut backend, &desk_sess, "get_clipboard_text", &json!({})).unwrap();
        assert_eq!(empty["has_text"], false);
        assert!(empty["text"].is_null());
        assert_eq!(empty["utf8_bytes"], 0);

        // Synthetic Unicode + multiline (LF + CRLF, Persian, CJK, emoji surrogate pairs, quotes).
        let sample = "Line 1: Hello, world!\nLine 2: \u{0633}\u{0644}\u{0627}\u{0645} \u{2014} \u{65E5}\u{672C}\u{8A9E} \u{1F680}\u{1F389}\r\nLine 3: \"exact\" \\ 'quotes'";
        let set_res = handle_op(
            &mut backend,
            &desk_sess,
            "set_clipboard_text",
            &json!({ "text": sample }),
        )
        .unwrap();
        assert_eq!(set_res["op"], "set_clipboard_text");
        assert_eq!(set_res["scope"], "desktop");
        assert_eq!(set_res["utf8_bytes"], sample.len());
        assert_eq!(set_res["utf16_units"], sample.encode_utf16().count());
        assert_eq!(set_res["chars_count"], sample.chars().count());
        assert_eq!(set_res["line_count"], 3);
        // Response must never echo clipboard contents.
        assert!(set_res.get("text").is_none());
        assert!(!set_res.to_string().contains("Hello"));
        assert_eq!(
            backend.events.last(),
            Some(&MockEvent::ClipboardSet {
                utf8_bytes: sample.len(),
                utf16_units: sample.encode_utf16().count(),
            })
        );

        // Deliberate get_clipboard_text returns exact original Unicode + multiline text.
        let got = handle_op(&mut backend, &desk_sess, "get_clipboard_text", &json!({})).unwrap();
        assert_eq!(got["has_text"], true);
        assert_eq!(got["text"], sample);
        assert_eq!(got["utf8_bytes"], sample.len());
        assert_eq!(got["utf16_units"], sample.encode_utf16().count());
        assert_eq!(got["line_count"], 3);

        // Empty string roundtrip is permitted.
        let set_empty = handle_op(
            &mut backend,
            &desk_sess,
            "set_clipboard_text",
            &json!({ "text": "" }),
        )
        .unwrap();
        assert_eq!(set_empty["utf8_bytes"], 0);
        assert_eq!(set_empty["line_count"], 0);
        let got_empty =
            handle_op(&mut backend, &desk_sess, "get_clipboard_text", &json!({})).unwrap();
        assert_eq!(got_empty["has_text"], true);
        assert_eq!(got_empty["text"], "");

        // Embedded NUL is rejected without echoing text.
        let nul_err = handle_op(
            &mut backend,
            &desk_sess,
            "set_clipboard_text",
            &json!({ "text": "secret-before\0secret-after" }),
        )
        .unwrap_err();
        assert!(nul_err.contains("NUL"), "err={nul_err}");
        assert!(!nul_err.contains("secret"));

        // Oversized payload (> MAX_CLIPBOARD_BYTES) is rejected without echoing text.
        let oversized = "Z".repeat(MAX_CLIPBOARD_BYTES + 1);
        let big_err = handle_op(
            &mut backend,
            &desk_sess,
            "set_clipboard_text",
            &json!({ "text": oversized }),
        )
        .unwrap_err();
        assert!(big_err.contains("exceeds maximum size"), "err={big_err}");
        assert!(!big_err.contains("ZZZZ"));

        // Window-scoped session cannot use desktop clipboard ops.
        let win_sess = || consented_session();
        let scope_err = handle_op(
            &mut backend,
            &win_sess,
            "set_clipboard_text",
            &json!({ "text": "blocked" }),
        )
        .unwrap_err();
        assert!(scope_err.contains("desktop session scope"), "err={scope_err}");
        let scope_get_err =
            handle_op(&mut backend, &win_sess, "get_clipboard_text", &json!({})).unwrap_err();
        assert!(
            scope_get_err.contains("desktop session scope"),
            "err={scope_get_err}"
        );

        // Stopped desktop session is rejected.
        let stopped_sess = || {
            let mut s = desktop_consented_session();
            s.stop_engaged = true;
            s
        };
        let stop_err = handle_op(
            &mut backend,
            &stopped_sess,
            "set_clipboard_text",
            &json!({ "text": "stopped" }),
        )
        .unwrap_err();
        assert!(stop_err.contains("stopped"), "err={stop_err}");

        // Expired desktop session is rejected.
        let expired_sess = || {
            let mut s = desktop_consented_session();
            s.expires_at = Some(s.now_secs.saturating_sub(1));
            s
        };
        let exp_err = handle_op(
            &mut backend,
            &expired_sess,
            "set_clipboard_text",
            &json!({ "text": "expired" }),
        )
        .unwrap_err();
        assert!(exp_err.contains("expired"), "err={exp_err}");

        // Locked desktop is rejected.
        let mut locked = MockInputBackend::new(true, None);
        let lock_err = handle_op(
            &mut locked,
            &desk_sess,
            "set_clipboard_text",
            &json!({ "text": "locked" }),
        )
        .unwrap_err();
        assert!(lock_err.contains("locked"), "err={lock_err}");

        // Simulated Win32 clipboard contention error propagates cleanly without echoing text.
        backend.clipboard_error = Some("OpenClipboard failed after 10 attempts".to_string());
        let busy_err = handle_op(
            &mut backend,
            &desk_sess,
            "set_clipboard_text",
            &json!({ "text": "sensitive-msg" }),
        )
        .unwrap_err();
        assert!(busy_err.contains("OpenClipboard"), "err={busy_err}");
        assert!(!busy_err.contains("sensitive-msg"));

        // Direct UTF-16 NUL padding & invalid surrogate checks.
        let mut padded = policy::encode_clipboard_utf16_nul(sample).unwrap();
        padded.extend_from_slice(&[0x0041, 0x0042]); // trailing garbage after NUL
        assert_eq!(policy::decode_clipboard_utf16_nul(&padded).unwrap(), sample);
        let bad_surrogate = [0xD800u16, 0x0000u16];
        let sur_err = policy::decode_clipboard_utf16_nul(&bad_surrogate).unwrap_err();
                assert!(sur_err.contains("UTF-16"), "err={sur_err}");
    }

    #[test]
    fn input_batch_happy_path_target_fenced_paste() {
        let mut backend = MockInputBackend::new(false, None);
        let desk_sess = || desktop_consented_session();
        let res = handle_op(
            &mut backend,
            &desk_sess,
            "input_batch",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "steps": [
                    { "op": "set_clipboard_text", "args": { "text": "hello batch" } },
                    { "op": "focus_window", "args": {} },
                    { "op": "mouse_click", "args": { "coordinate_mode": "screen_physical", "x": 2050, "y": 150, "button": "left" } },
                    { "op": "key_press", "args": { "key": "v", "modifiers": ["ctrl"] } }
                ]
            }),
        )
        .unwrap();
        assert_eq!(res["completed"], true);
        assert_eq!(res["completed_count"], 4);
        assert_eq!(backend.clipboard_text.as_deref(), Some("hello batch"));
        assert!(backend.events.iter().any(|e| matches!(e, MockEvent::Key { vk: 0x56, down: true })));
    }

    #[test]
    fn input_batch_fails_closed_on_focus_loss_before_batch() {
        let mut backend = MockInputBackend::new(false, None);
        let desk_sess = || desktop_consented_session();
        let res = handle_op(
            &mut backend,
            &desk_sess,
            "input_batch",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "steps": [
                    { "op": "mouse_click", "args": { "coordinate_mode": "screen_physical", "x": 2050, "y": 150, "button": "left" } },
                    { "op": "key_press", "args": { "key": "v", "modifiers": ["ctrl"] } }
                ]
            }),
        )
        .unwrap();
        assert_eq!(res["completed"], false);
        assert_eq!(res["completed_count"], 0);
        assert_eq!(res["failed_step_index"], 0);
        assert_eq!(res["failed_op"], "mouse_click");
        assert!(res["error"].as_str().unwrap().contains("not the foreground window"));
        assert!(backend.events.is_empty());
    }

    #[test]
    fn input_batch_fails_closed_mid_batch_on_focus_loss_without_refocus() {
        let mut backend = MockInputBackend::new(false, None);
        backend.drop_foreground_after_events = Some(1);
        let desk_sess = || desktop_consented_session();
        let res = handle_op(
            &mut backend,
            &desk_sess,
            "input_batch",
            &json!({
                "target": { "hwnd": 1001, "expected_pid": 4242 },
                "steps": [
                    { "op": "set_clipboard_text", "args": { "text": "guarded paste" } },
                    { "op": "mouse_click", "args": { "coordinate_mode": "screen_physical", "x": 150, "y": 160, "button": "left" } },
                    { "op": "key_press", "args": { "key": "v", "modifiers": ["ctrl"] } }
                ]
            }),
        )
        .unwrap();
        assert_eq!(res["completed"], false);
        assert_eq!(res["completed_count"], 1);
        assert_eq!(res["failed_step_index"], 1);
        assert_eq!(res["failed_op"], "mouse_click");
        assert!(res["error"].as_str().unwrap().contains("not the foreground window"));
        assert!(!backend.events.iter().any(|e| matches!(e, MockEvent::Key { .. })));
        assert!(!backend.windows.iter().find(|w| w.hwnd == 1001).unwrap().is_foreground);
    }

    #[test]
    fn input_batch_fails_closed_on_stale_identity() {
        let mut backend = MockInputBackend::new(false, None);
        let desk_sess = || desktop_consented_session();
        let res = handle_op(
            &mut backend,
            &desk_sess,
            "input_batch",
            &json!({
                "target": { "hwnd": 1001, "expected_pid": 9999 },
                "steps": [
                    { "op": "focus_window", "args": {} },
                    { "op": "key_press", "args": { "key": "v", "modifiers": ["ctrl"] } }
                ]
            }),
        )
        .unwrap();
        assert_eq!(res["completed"], false);
        assert_eq!(res["completed_count"], 0);
        assert_eq!(res["failed_step_index"], 0);
        assert_eq!(res["failed_op"], "focus_window");
        assert!(res["error"].as_str().unwrap().contains("pid"));
        assert!(backend.events.is_empty());
    }

    #[test]
    fn input_batch_rejects_bundling_clipboard_or_paste_with_enter_submit() {
        let mut backend = MockInputBackend::new(false, None);
        let desk_sess = || desktop_consented_session();
        let err = handle_op(
            &mut backend,
            &desk_sess,
            "input_batch",
            &json!({
                "target": { "hwnd": 1001, "expected_pid": 4242 },
                "steps": [
                    { "op": "set_clipboard_text", "args": { "text": "do not auto submit" } },
                    { "op": "key_press", "args": { "key": "v", "modifiers": ["ctrl"] } },
                    { "op": "key_press", "args": { "key": "enter" } }
                ]
            }),
        )
        .unwrap_err();
        assert!(err.contains("forbids combining clipboard/paste"), "err={err}");
                assert!(backend.clipboard_text.is_none());
        assert!(backend.events.is_empty());
    }

    #[test]
    fn input_batch_rejects_trailing_click_after_paste_and_refocus() {
        let mut backend = MockInputBackend::new(false, None);
        let desk_sess = || desktop_consented_session();

        // Trailing mouse_click (e.g. arbitrary Send button click) after Ctrl+V is rejected upfront.
        let err_click = handle_op(
            &mut backend,
            &desk_sess,
            "input_batch",
            &json!({
                "target": { "hwnd": 1001, "expected_pid": 4242 },
                "steps": [
                    { "op": "set_clipboard_text", "args": { "text": "no send click" } },
                    { "op": "key_press", "args": { "key": "v", "modifiers": ["ctrl"] } },
                    { "op": "mouse_click", "args": { "coordinate_mode": "screen_physical", "x": 150, "y": 160, "button": "left" } }
                ]
            }),
        )
        .unwrap_err();
        assert!(err_click.contains("final step"), "err={err_click}");
        assert!(backend.clipboard_text.is_none());
        assert!(backend.events.is_empty());

        // Duplicate focus_window is rejected upfront.
        let err_dup = handle_op(
            &mut backend,
            &desk_sess,
            "input_batch",
            &json!({
                "target": { "hwnd": 1001, "expected_pid": 4242 },
                "steps": [
                    { "op": "focus_window", "args": {} },
                    { "op": "focus_window", "args": {} }
                ]
            }),
        )
        .unwrap_err();
        assert!(err_dup.contains("at most one focus_window"), "err={err_dup}");

        // Late focus_window after mouse_click (mid-sequence re-focus) is rejected upfront.
        let err_late = handle_op(
            &mut backend,
            &desk_sess,
            "input_batch",
            &json!({
                "target": { "hwnd": 1001, "expected_pid": 4242 },
                "steps": [
                    { "op": "mouse_click", "args": { "coordinate_mode": "screen_physical", "x": 150, "y": 160, "button": "left" } },
                    { "op": "focus_window", "args": {} }
                ]
            }),
        )
        .unwrap_err();
        assert!(err_late.contains("forbids focus_window after"), "err={err_late}");
    }

    #[test]
    fn uia_set_value_and_invoke_enforce_identity_safety_and_readback() {
        let mut backend = MockInputBackend::new(false, None);
        let desk_sess = || desktop_consented_session();

        // Background (non-foreground) writable Edit succeeds with exact readback match and does not steal focus.
        let set_res = handle_op(
            &mut backend,
            &desk_sess,
            "uia_set_value",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Edit", "automation_id": "draft_box" },
                "value": "Hello UIA \u{1F680}"
            }),
        )
        .unwrap();
        assert_eq!(set_res["was_foreground"], false);
        assert_eq!(set_res["verified_value_matches"], true);
        assert_eq!(set_res["written_utf8_bytes"], "Hello UIA \u{1F680}".len());
        assert_eq!(set_res["readback_utf8_bytes"], "Hello UIA \u{1F680}".len());
        assert!(!backend.windows.iter().find(|w| w.hwnd == 1002).unwrap().is_foreground);

        // Password control is refused fail-closed.
        let pw_err = handle_op(
            &mut backend,
            &desk_sess,
            "uia_set_value",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Edit", "automation_id": "pw_box" },
                "value": "secret"
            }),
        )
        .unwrap_err();
        assert!(pw_err.contains("no matching visible non-password"), "err={pw_err}");

        // Read-only control is refused fail-closed.
        let ro_err = handle_op(
            &mut backend,
            &desk_sess,
            "uia_set_value",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Edit", "automation_id": "ro_box" },
                "value": "nope"
            }),
        )
        .unwrap_err();
        assert!(ro_err.contains("read-only"), "err={ro_err}");

        // Simulated provider truncation reports verified_value_matches=false truthfully.
        backend.uia_controls[0].simulate_readback_mismatch = true;
        let mm_res = handle_op(
            &mut backend,
            &desk_sess,
            "uia_set_value",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Edit", "automation_id": "draft_box" },
                "value": "abcde"
            }),
        )
        .unwrap();
        assert_eq!(mm_res["verified_value_matches"], false);
        assert_eq!(mm_res["written_utf8_bytes"], 5);
        assert_eq!(mm_res["readback_utf8_bytes"], 4);

        // uia_invoke succeeds on enabled Button, rejects disabled Button and ambiguous matches.
        let inv_res = handle_op(
            &mut backend,
            &desk_sess,
            "uia_invoke",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Button", "automation_id": "submit_btn" }
            }),
        )
        .unwrap();
        assert_eq!(inv_res["invoked"], true);
        assert_eq!(inv_res["was_foreground"], false);

        let dis_err = handle_op(
            &mut backend,
            &desk_sess,
            "uia_invoke",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Button", "automation_id": "disabled_btn" }
            }),
        )
        .unwrap_err();
        assert!(dis_err.contains("disabled"), "err={dis_err}");

        // Ambiguous selector (duplicate button name) fails closed.
        let dup = backend.uia_controls.iter().find(|c| c.automation_id == "submit_btn").unwrap().clone();
        backend.uia_controls.push(dup);
        let amb_err = handle_op(
            &mut backend,
            &desk_sess,
            "uia_invoke",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Button", "name": "Submit" }
            }),
        )
        .unwrap_err();
                assert!(amb_err.contains("ambiguous"), "err={amb_err}");

        // Fail-closed helper for get_CurrentIsOffscreen HRESULT failure.
        assert!(crate::uia::is_offscreen_probe_hidden(-2147467259, 0));
        assert!(crate::uia::is_offscreen_probe_hidden(0, 1));
        assert!(!crate::uia::is_offscreen_probe_hidden(0, 0));

        // Pre-mutation recheck aborts if operator stop engages after initial check (before write).
        let calls = std::cell::Cell::new(0usize);
        let flip_stop_sess = || {
            let n = calls.get();
            calls.set(n + 1);
            let mut s = desktop_consented_session();
            if n >= 1 {
                s.stop_engaged = true;
            }
            s
        };
        let mut backend2 = MockInputBackend::new(false, None);
        let stop_err = handle_op(
            &mut backend2,
            &flip_stop_sess,
            "uia_set_value",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Edit", "automation_id": "draft_box" },
                "value": "blocked"
            }),
        )
        .unwrap_err();
        assert!(stop_err.contains("stop"), "err={stop_err}");
        assert!(backend2.events.is_empty());
    }

    #[test]
    fn focus_window_fails_closed_on_denied_promotion_even_when_api_returns_true() {
        assert!(crate::win32::focus_promotion_succeeded(1002, 1002));
        assert!(!crate::win32::focus_promotion_succeeded(1002, 1001));
        assert!(!crate::win32::focus_promotion_succeeded(0, 0));

        let mut backend = MockInputBackend::new(false, None);
        backend.simulate_focus_denied_with_true_return = true;
        let desk_sess = || desktop_consented_session();
        let err = handle_op(
            &mut backend,
            &desk_sess,
            "focus_window",
            &json!({ "hwnd": 1002, "expected_pid": 4343 }),
        )
        .unwrap_err();
        assert!(err.contains("set_foreground_returned=true"), "err={err}");
        assert!(err.contains("foreground_before_hwnd=1001"), "err={err}");
        assert!(err.contains("foreground_after_hwnd=1001"), "err={err}");

        // When promotion actually succeeds, before/after foreground and verified flag are reported.
        backend.simulate_focus_denied_with_true_return = false;
        let ok = handle_op(
            &mut backend,
            &desk_sess,
            "focus_window",
            &json!({ "hwnd": 1002, "expected_pid": 4343 }),
        )
        .unwrap();
        assert_eq!(ok["foreground_before_hwnd"], 1001);
        assert_eq!(ok["foreground_after_hwnd"], 1002);
        assert_eq!(ok["set_foreground_returned"], true);
        assert_eq!(ok["foreground_verified"], true);
    }

    #[test]
    fn uia_diagnostics_and_readback_scope_are_bounded_and_redact_sensitive_values() {
        let mut backend = MockInputBackend::new(false, None);
        let desk_sess = || desktop_consented_session();

        // Successful write exposes readback_scope, independent_verification_required, before/after fg, and diagnostics.
        let ok = handle_op(
            &mut backend,
            &desk_sess,
            "uia_set_value",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Edit", "automation_id": "draft_box" },
                "value": "fresh draft check"
            }),
        )
        .unwrap();
        assert_eq!(ok["immediate_readback_matches"], true);
        assert_eq!(ok["readback_scope"], "same_com_element_immediate");
        assert_eq!(ok["independent_verification_required"], true);
        assert_eq!(ok["foreground_before_hwnd"], 1001);
        assert_eq!(ok["foreground_after_hwnd"], 1001);
        assert_eq!(ok["foreground_changed"], false);
        assert_eq!(ok["diagnostics"]["dpi_awareness"], "per_monitor_v2");
        assert_eq!(ok["diagnostics"]["final_matches"], 1);

        // Mismatch error includes bounded diagnostics (view/dpi/bounds) and never leaks raw password/value text.
        let miss = handle_op(
            &mut backend,
            &desk_sess,
            "uia_set_value",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": {
                    "role": "Edit",
                    "name": "Draft",
                    "expected_bounds_px": { "x": 1, "y": 1, "width": 10, "height": 10 }
                },
                "value": "TOP_SECRET_NEVER_LOG"
            }),
        )
        .unwrap_err();
        assert!(miss.contains("dpi=per_monitor_v2"), "miss={miss}");
        assert!(miss.contains("role_matches="), "miss={miss}");
        assert!(!miss.contains("TOP_SECRET_NEVER_LOG"), "miss={miss}");
    }

    #[test]
    fn uia_non_interference_preflight_and_wrapping_tick_idle() {
        use crate::backend::{
            compute_wrapping_tick_idle_ms, SessionActivityStatus, MAX_UNAMBIGUOUS_TICK_IDLE_MS,
        };

        // 32-bit GetTickCount wraparound handling (~49.7 day wrap) with conservative future/ambiguous tick guard.
        assert_eq!(compute_wrapping_tick_idle_ms(5_000, 3_500), Some(1_500));
        assert_eq!(compute_wrapping_tick_idle_ms(100, u32::MAX - 400), Some(501));
        assert_eq!(compute_wrapping_tick_idle_ms(0, u32::MAX), Some(1));
        assert_eq!(
            compute_wrapping_tick_idle_ms(MAX_UNAMBIGUOUS_TICK_IDLE_MS, 0),
            Some(MAX_UNAMBIGUOUS_TICK_IDLE_MS as u64)
        );
        // Future/non-monotonic or ambiguous (>= 0x8000_0000 ms) tick must return None (unknown), never ~49.7d idle.
        assert_eq!(compute_wrapping_tick_idle_ms(1_000, 1_001), None);
        assert_eq!(compute_wrapping_tick_idle_ms(1_000, 1_500), None);
        assert_eq!(compute_wrapping_tick_idle_ms(u32::MAX, 0), None);
        assert_eq!(
            compute_wrapping_tick_idle_ms(MAX_UNAMBIGUOUS_TICK_IDLE_MS.wrapping_add(1), 0),
            None
        );

        let mut backend = MockInputBackend::new(false, None);
        let desk_sess = || desktop_consented_session();

        // session_status exposes read-only foreground_and_idle and max_preflight_idle_ms bound.
        let st = handle_op(&mut backend, &desk_sess, "session_status", &json!({})).unwrap();
        assert_eq!(st["foreground_and_idle"]["foreground_hwnd"], 1001);
        assert_eq!(st["foreground_and_idle"]["session_idle_ms"], 5_000);
        assert_eq!(st["foreground_and_idle"]["idle_includes_injected_input"], true);
        assert_eq!(st["foreground_and_idle"]["idle_non_atomic_hint"], true);
        assert_eq!(st["bounds"]["max_preflight_idle_ms"], 600_000);

        // Default behavior unchanged: background hwnd 1002 succeeds when preflight omitted.
        let ok_bg = handle_op(
            &mut backend,
            &desk_sess,
            "uia_set_value",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Edit", "name": "Draft Input", "automation_id": "draft_box" },
                "value": "bg ok"
            }),
        )
        .unwrap();
        assert_eq!(ok_bg["denied"], false);
        assert_eq!(ok_bg["mutated"], true);

        // require_target_foreground denies background hwnd 1002 at preflight without mutating.
        let events_before = backend.events.len();
        let denied_fg = handle_op(
            &mut backend,
            &desk_sess,
            "uia_set_value",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Edit", "name": "Draft Input", "automation_id": "draft_box" },
                "value": "blocked",
                "require_target_foreground": true
            }),
        )
        .unwrap();
        assert_eq!(denied_fg["denied"], true);
        assert_eq!(denied_fg["mutated"], false);
        assert_eq!(denied_fg["denial"]["reason"], "target_not_foreground");
        assert_eq!(denied_fg["denial"]["stage"], "preflight");
        assert_eq!(denied_fg["denial"]["foreground_hwnd"], 1001);
        assert_eq!(backend.events.len(), events_before);

        // min_session_idle_ms denies active session at preflight for uia_invoke.
        backend.session_idle_ms = Some(400);
        let denied_idle = handle_op(
            &mut backend,
            &desk_sess,
            "uia_invoke",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Button", "name": "Submit", "automation_id": "submit_btn" },
                "min_session_idle_ms": 2000
            }),
        )
        .unwrap();
        assert_eq!(denied_idle["denied"], true);
        assert_eq!(denied_idle["mutated"], false);
        assert_eq!(denied_idle["invoked"], false);
        assert_eq!(denied_idle["denial"]["reason"], "session_idle_below_minimum");
        assert_eq!(denied_idle["denial"]["stage"], "preflight");
        assert_eq!(denied_idle["denial"]["session_idle_ms"], 400);
        assert_eq!(backend.events.len(), events_before);

        // min_session_idle_ms fails closed when idle probe is unavailable.
        backend.session_idle_ms = None;
        let denied_unavail = handle_op(
            &mut backend,
            &desk_sess,
            "uia_set_value",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Edit", "name": "Draft Input", "automation_id": "draft_box" },
                "value": "blocked",
                "min_session_idle_ms": 1000
            }),
        )
        .unwrap();
        assert_eq!(denied_unavail["denied"], true);
        assert_eq!(denied_unavail["denial"]["reason"], "session_idle_unavailable");
        assert_eq!(denied_unavail["denial"]["stage"], "preflight");
        assert_eq!(backend.events.len(), events_before);

        // Mid-flight change caught at pre_mutation_recheck before mutation occurs.
        backend.session_idle_ms = Some(5_000);
        let _ = handle_op(
            &mut backend,
            &desk_sess,
            "focus_window",
            &json!({ "hwnd": 1002, "expected_pid": 4343 }),
        )
        .unwrap();
        let events_after_focus = backend.events.len();
        backend.pre_mutate_activity_override = Some(SessionActivityStatus {
            foreground_hwnd: 1001,
            foreground_pid: Some(4242),
            session_idle_ms: Some(120),
            idle_source: "mock_get_last_input_info",
            idle_includes_injected_input: true,
            idle_non_atomic_hint: true,
        });
        let denied_mid = handle_op(
            &mut backend,
            &desk_sess,
            "uia_set_value",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Edit", "name": "Draft Input", "automation_id": "draft_box" },
                "value": "blocked midflight",
                "require_target_foreground": true,
                "min_session_idle_ms": 1000
            }),
        )
        .unwrap();
        assert_eq!(denied_mid["denied"], true);
        assert_eq!(denied_mid["mutated"], false);
        assert_eq!(denied_mid["denial"]["reason"], "target_not_foreground");
        assert_eq!(denied_mid["denial"]["stage"], "pre_mutation_recheck");
        assert_eq!(backend.events.len(), events_after_focus);
        backend.pre_mutate_activity_override = None;

        // With target foreground and session idle, both preflight checks pass and mutate.
        let ok_preflight = handle_op(
            &mut backend,
            &desk_sess,
            "uia_invoke",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Button", "name": "Submit", "automation_id": "submit_btn" },
                "require_target_foreground": true,
                "min_session_idle_ms": 1000
            }),
        )
        .unwrap();
        assert_eq!(ok_preflight["denied"], false);
        assert_eq!(ok_preflight["mutated"], true);
        assert_eq!(ok_preflight["invoked"], true);

        // Nested preflight: { ... } enforces the exact same guards (never silently ignored).
        let _ = handle_op(
            &mut backend,
            &desk_sess,
            "focus_window",
            &json!({ "hwnd": 1001, "expected_pid": 4242 }),
        )
        .unwrap();
        let events_before_nested = backend.events.len();
        let nested_denied_fg = handle_op(
            &mut backend,
            &desk_sess,
            "uia_set_value",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Edit", "name": "Draft Input", "automation_id": "draft_box" },
                "value": "blocked nested",
                "preflight": { "require_target_foreground": true }
            }),
        )
        .unwrap();
        assert_eq!(nested_denied_fg["denied"], true);
        assert_eq!(nested_denied_fg["mutated"], false);
        assert_eq!(nested_denied_fg["denial"]["reason"], "target_not_foreground");
        assert_eq!(nested_denied_fg["denial"]["stage"], "preflight");
        assert_eq!(backend.events.len(), events_before_nested);

        backend.session_idle_ms = Some(250);
        let nested_denied_idle = handle_op(
            &mut backend,
            &desk_sess,
            "uia_invoke",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Button", "name": "Submit", "automation_id": "submit_btn" },
                "preflight": { "min_session_idle_ms": 2000 }
            }),
        )
        .unwrap();
        assert_eq!(nested_denied_idle["denied"], true);
        assert_eq!(nested_denied_idle["invoked"], false);
        assert_eq!(nested_denied_idle["denial"]["reason"], "session_idle_below_minimum");
        assert_eq!(backend.events.len(), events_before_nested);
        backend.session_idle_ms = Some(5_000);

        // Reject mixed top-level + nested preflight, unknown keys inside preflight, non-object preflight, and invalid bounds/types.
        for bad_args in [
            json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Edit", "name": "Draft Input", "automation_id": "draft_box" },
                "value": "x",
                "require_target_foreground": false,
                "preflight": { "require_target_foreground": true }
            }),
            json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Edit", "name": "Draft Input", "automation_id": "draft_box" },
                "value": "x",
                "min_session_idle_ms": 1000,
                "preflight": { "require_target_foreground": true }
            }),
            json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Edit", "name": "Draft Input", "automation_id": "draft_box" },
                "value": "x",
                "preflight": { "require_foreground": true }
            }),
            json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Edit", "name": "Draft Input", "automation_id": "draft_box" },
                "value": "x",
                "preflight": true
            }),
            json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Edit", "name": "Draft Input", "automation_id": "draft_box" },
                "value": "x",
                "preflight": { "require_target_foreground": "yes" }
            }),
            json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Edit", "name": "Draft Input", "automation_id": "draft_box" },
                "value": "x",
                "min_session_idle_ms": 0
            }),
            json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Edit", "name": "Draft Input", "automation_id": "draft_box" },
                "value": "x",
                "preflight": { "min_session_idle_ms": 600_001 }
            }),
        ] {
            assert!(
                handle_op(&mut backend, &desk_sess, "uia_set_value", &bad_args).is_err(),
                "expected error for bad_args={bad_args}"
            );
        }
    }
    #[test]
    fn uia_toggle_and_select_enforce_patterns_tristate_preflight_and_safety() {
        let mut backend = MockInputBackend::new(false, None);
        let desk_sess = consented_desktop_session;

        // Target 1002 is NOT foreground initially (foreground is 1001).
        // 1. Tri-state toggle executes strictly one Toggle() per call: off -> on -> indeterminate -> off
        for (before, after) in [("off", "on"), ("on", "indeterminate"), ("indeterminate", "off")] {
            let res = handle_op(
                &mut backend,
                &desk_sess,
                "uia_toggle",
                &json!({
                    "target": { "hwnd": 1002, "expected_pid": 4343 },
                    "selector": { "role": "CheckBox", "name": "Enable Sync", "automation_id": "sync_chk" }
                }),
            )
            .unwrap();
            assert_eq!(res["op"], "uia_toggle");
            assert_eq!(res["denied"], false);
            assert_eq!(res["mutated"], true);
            assert_eq!(res["toggled"], true);
            assert_eq!(res["was_foreground"], false);
            assert_eq!(res["foreground_changed"], false);
            assert_eq!(res["toggle_state_before"], before);
            assert_eq!(res["toggle_state_after"], after);
            assert_eq!(res["state_changed"], true);
            assert_eq!(res["independent_verification_required"], true);
        }

        // 2. SelectionItem Select() selects Option A (clearing Option B) and is idempotent on repeat
        let sel_a = handle_op(
            &mut backend,
            &desk_sess,
            "uia_select",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "RadioButton", "name": "Option A", "automation_id": "opt_a" }
            }),
        )
        .unwrap();
        assert_eq!(sel_a["op"], "uia_select");
        assert_eq!(sel_a["denied"], false);
        assert_eq!(sel_a["mutated"], true);
        assert_eq!(sel_a["selected"], true);
        assert_eq!(sel_a["is_selected_before"], false);
        assert_eq!(sel_a["is_selected_after"], true);
        assert_eq!(sel_a["state_changed"], true);
        assert_eq!(sel_a["independent_verification_required"], true);

        let sel_a_again = handle_op(
            &mut backend,
            &desk_sess,
            "uia_select",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "RadioButton", "name": "Option A", "automation_id": "opt_a" }
            }),
        )
        .unwrap();
        assert_eq!(sel_a_again["is_selected_before"], true);
        assert_eq!(sel_a_again["is_selected_after"], true);
        assert_eq!(sel_a_again["state_changed"], false);

        // Option B was cleared by Option A selection, so selecting B transitions false -> true
        let sel_b = handle_op(
            &mut backend,
            &desk_sess,
            "uia_select",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "RadioButton", "name": "Option B", "automation_id": "opt_b" }
            }),
        )
        .unwrap();
        assert_eq!(sel_b["is_selected_before"], false);
        assert_eq!(sel_b["is_selected_after"], true);
        assert_eq!(sel_b["state_changed"], true);

        // 3. Unsupported pattern fails closed (no click/selection fallback)
        assert!(handle_op(
            &mut backend,
            &desk_sess,
            "uia_toggle",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Button", "name": "Submit", "automation_id": "submit_btn" }
            }),
        )
        .is_err());
        assert!(handle_op(
            &mut backend,
            &desk_sess,
            "uia_select",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "CheckBox", "name": "Enable Sync", "automation_id": "sync_chk" }
            }),
        )
        .is_err());

        // 4. Ambiguous selector fails closed
        assert!(handle_op(
            &mut backend,
            &desk_sess,
            "uia_select",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "RadioButton" }
            }),
        )
        .is_err());

        // 5. Stale PID fails closed
        assert!(handle_op(
            &mut backend,
            &desk_sess,
            "uia_toggle",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 9999 },
                "selector": { "role": "CheckBox", "name": "Enable Sync", "automation_id": "sync_chk" }
            }),
        )
        .is_err());

        // 6. Offscreen and disabled controls fail closed
        assert!(handle_op(
            &mut backend,
            &desk_sess,
            "uia_toggle",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "CheckBox", "name": "Hidden Toggle", "automation_id": "hidden_chk" }
            }),
        )
        .is_err());
        assert!(handle_op(
            &mut backend,
            &desk_sess,
            "uia_toggle",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "CheckBox", "name": "Disabled Toggle", "automation_id": "disabled_chk" }
            }),
        )
        .is_err());

        // 7. Preflight denial (require_target_foreground and min_session_idle_ms) prevents mutation
        let events_before = backend.events.len();
        let denied_fg = handle_op(
            &mut backend,
            &desk_sess,
            "uia_toggle",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "CheckBox", "name": "Enable Sync", "automation_id": "sync_chk" },
                "preflight": { "require_target_foreground": true }
            }),
        )
        .unwrap();
        assert_eq!(denied_fg["denied"], true);
        assert_eq!(denied_fg["mutated"], false);
        assert_eq!(denied_fg["toggled"], false);
        assert_eq!(denied_fg["denial"]["reason"], "target_not_foreground");

        backend.session_idle_ms = Some(100);
        let denied_idle = handle_op(
            &mut backend,
            &desk_sess,
            "uia_select",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "RadioButton", "name": "Option A", "automation_id": "opt_a" },
                "preflight": { "min_session_idle_ms": 2000 }
            }),
        )
        .unwrap();
        assert_eq!(denied_idle["denied"], true);
        assert_eq!(denied_idle["mutated"], false);
        assert_eq!(denied_idle["selected"], false);
        assert_eq!(denied_idle["denial"]["reason"], "session_idle_below_minimum");
        assert_eq!(backend.events.len(), events_before);
    }

    #[test]
    fn uia_action_with_opt_in_fresh_observation_and_failure_isolation() {
        let mut backend = MockInputBackend::new(false, None);
        let sess = consented_desktop_session;

        // 1. uia_set_value + observe: verify_value (exact match)
        let ok = handle_op(
            &mut backend,
            &sess,
            "uia_set_value",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Edit", "name": "Draft Input", "automation_id": "draft_box" },
                "value": "Hello STEP-49A
Line 2",
                "observe": { "mode": "verify_value", "timeout_ms": 1200 }
            }),
        )
        .unwrap();
        assert_eq!(ok["mutated"], true);
        assert_eq!(ok["independent_verification_required"], false);
        assert_eq!(ok["observation"]["mode"], "verify_value");
        assert_eq!(ok["observation"]["fresh_uia_session"], true);
        assert_eq!(ok["observation"]["status"], "ok");
        assert_eq!(ok["observation"]["exact_match"], true);
        assert_eq!(ok["observation"]["normalized_lf_match"], true);
        assert_eq!(ok["observation"]["actual_sha256"], ok["observation"]["expected_sha256"]);

        // 2. uia_set_value + observe mismatch: mutation preserved, independent verification stays required
        backend.simulate_value_observe_mode = Some("mismatch");
        let mm = handle_op(
            &mut backend,
            &sess,
            "uia_set_value",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Edit", "name": "Draft Input", "automation_id": "draft_box" },
                "value": "Draft mismatch check",
                "observe": { "mode": "verify_value" }
            }),
        )
        .unwrap();
        assert_eq!(mm["mutated"], true);
        assert_eq!(mm["independent_verification_required"], true);
        assert_eq!(mm["observation"]["status"], "mismatch");
        assert_eq!(mm["observation"]["exact_match"], false);

        // 3. uia_set_value + observe timeout: mutation preserved, no retry, honest timeout status
        let ev_before = backend.events.len();
        backend.simulate_value_observe_mode = Some("timeout");
        let to = handle_op(
            &mut backend,
            &sess,
            "uia_set_value",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Edit", "name": "Draft Input", "automation_id": "draft_box" },
                "value": "Draft timeout check",
                "observe": { "mode": "verify_value" }
            }),
        )
        .unwrap();
        assert_eq!(to["mutated"], true);
        assert_eq!(to["independent_verification_required"], true);
        assert_eq!(to["observation"]["status"], "timeout");
        assert_eq!(backend.events.len(), ev_before + 1);

        // 4. uia_set_value + observe truncated: never matches, reports lower bound
        backend.simulate_value_observe_mode = Some("truncated");
        let tr = handle_op(
            &mut backend,
            &sess,
            "uia_set_value",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Edit", "name": "Draft Input", "automation_id": "draft_box" },
                "value": "Draft trunc check",
                "observe": { "mode": "verify_value" }
            }),
        )
        .unwrap();
        assert_eq!(tr["mutated"], true);
        assert_eq!(tr["independent_verification_required"], true);
        assert_eq!(tr["observation"]["truncated"], true);
        assert_eq!(tr["observation"]["exact_match"], false);
        assert!(tr["observation"]["actual_utf8_bytes"].is_null());
        assert_eq!(tr["observation"]["actual_utf8_bytes_lower_bound"], 32768);
        backend.simulate_value_observe_mode = None;

        // 5. Preflight denial skips both mutation and observation
        let desk_sess = consented_desktop_session;
        let denied = handle_op(
            &mut backend,
            &desk_sess,
            "uia_set_value",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Edit", "name": "Draft Input", "automation_id": "draft_box" },
                "value": "blocked",
                "preflight": { "require_target_foreground": true },
                "observe": { "mode": "verify_value" }
            }),
        )
        .unwrap();
        assert_eq!(denied["denied"], true);
        assert_eq!(denied["mutated"], false);
        assert!(denied.get("observation").is_none());

        // 6. uia_invoke + observe: window_summary (filtered, truthful completeness)
        let inv = handle_op(
            &mut backend,
            &sess,
            "uia_invoke",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Button", "name": "Submit", "automation_id": "submit_btn" },
                "observe": {
                    "mode": "window_summary",
                    "interactive_only": true,
                    "roles": ["Button", "Edit"],
                    "max_nodes": 10,
                    "max_chars": 1000
                }
            }),
        )
        .unwrap();
        assert_eq!(inv["invoked"], true);
        assert_eq!(inv["observation"]["mode"], "window_summary");
        assert_eq!(inv["observation"]["fresh_uia_session"], true);
        assert_eq!(inv["observation"]["status"], "ok");
        assert_eq!(inv["observation"]["filtered"], true);
        assert_eq!(inv["observation"]["complete"], true);
        assert!(inv["observation"]["omitted_password_nodes"].as_u64().unwrap() >= 1);

        // 7. uia_invoke + observe partial & timeout preserve invoked=true
        backend.simulate_window_observe_mode = Some("partial");
        let inv_partial = handle_op(
            &mut backend,
            &sess,
            "uia_invoke",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Button", "name": "Submit", "automation_id": "submit_btn" },
                "observe": { "mode": "window_summary" }
            }),
        )
        .unwrap();
        assert_eq!(inv_partial["invoked"], true);
        assert_eq!(inv_partial["observation"]["status"], "partial");
        assert_eq!(inv_partial["observation"]["complete"], false);
        assert_eq!(inv_partial["observation"]["timed_out"], true);

        backend.simulate_window_observe_mode = Some("timeout");
        let inv_to = handle_op(
            &mut backend,
            &sess,
            "uia_invoke",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Button", "name": "Submit", "automation_id": "submit_btn" },
                "observe": { "mode": "window_summary" }
            }),
        )
        .unwrap();
        assert_eq!(inv_to["invoked"], true);
        assert_eq!(inv_to["observation"]["status"], "timeout");
        assert_eq!(inv_to["observation"]["complete"], false);
        backend.simulate_window_observe_mode = None;

        // 8. Reject invalid observe options (including auto_send)
        for bad in [
            json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Edit", "name": "Draft Input", "automation_id": "draft_box" },
                "value": "x",
                "observe": { "mode": "verify_value", "auto_send": true }
            }),
            json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Edit", "name": "Draft Input", "automation_id": "draft_box" },
                "value": "x",
                "observe": { "mode": "window_summary" }
            }),
        ] {
            assert!(handle_op(&mut backend, &sess, "uia_set_value", &bad).is_err());
        }
        for bad in [
            json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Button", "name": "Submit", "automation_id": "submit_btn" },
                "observe": { "mode": "window_summary", "roles": [] }
            }),
            json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Button", "name": "Submit", "automation_id": "submit_btn" },
                "observe": { "mode": "verify_value" }
            }),
        ] {
            assert!(handle_op(&mut backend, &sess, "uia_invoke", &bad).is_err());
        }
    }

    #[test]
    fn owner_bound_session_lifetime_fails_closed_on_death_pid_reuse_stale_and_stop() {
        let dir = std::env::temp_dir().join(format!(
            "smh-step49l-owner-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let stop_file = dir.join("stop.flag");
        let owner_file = dir.join("owner.json");
        let expires_file = dir.join("expires.txt");

        let valid_owner_json = r#"{"version":1,"mode":"owner_bound","owner_pid":42424,"owner_creation_time_100ns":134000000000000000,"started_at":1700000000}"#;
        std::fs::write(&owner_file, valid_owner_json).unwrap();

        let make_sess = |now_secs: u64, probe: &dyn Fn(&policy::OwnerProcessIdentity) -> policy::OwnerLivenessStatus| {
            LocalOperatorSession::from_raw_with_owner_probe(
                Some("desktop"),
                Some("1"),
                None,
                Some(stop_file.to_str().unwrap()),
                None,
                None,
                Some(owner_file.to_str().unwrap()),
                None,
                None,
                Some("1"),
                now_secs,
                probe,
            )
        };

        // 1. Active owner-bound session remains valid indefinitely (well past 1800s) with remaining_secs = None
        let alive_sess = make_sess(1_700_100_000, &|_| policy::OwnerLivenessStatus::AliveVerified);
        assert_eq!(alive_sess.lifetime_mode, policy::SessionLifetimeMode::OwnerBound);
        assert_eq!(alive_sess.remaining_secs(), None);
        assert_eq!(alive_sess.expires_at, None);
        assert_eq!(alive_sess.owner_alive(), Some(true));
        assert!(alive_sess.validate_native_session_controls().is_ok());

        let mut backend = MockInputBackend::new(false, None);
        let status = handle_op(&mut backend, &|| alive_sess.clone(), "session_status", &json!({})).unwrap();
        assert_eq!(status["lifetime_mode"], "owner_bound");
        assert!(status["remaining_secs"].is_null());
        assert!(status["expires_at"].is_null());
        assert_eq!(status["owner_file_configured"], true);
        assert_eq!(status["owner_pid"], 42424);
        assert_eq!(status["owner_alive"], true);
        assert_eq!(status["owner_liveness"], "alive_verified");
        assert_eq!(status["native_session_valid"], true);

        // 2. Simulated owner death fails closed
        let dead_sess = make_sess(1_700_100_005, &|_| policy::OwnerLivenessStatus::NotRunning);
        assert_eq!(dead_sess.owner_alive(), Some(false));
        let err = dead_sess.validate_native_session_controls().unwrap_err();
        assert!(err.contains("no longer running"), "unexpected err: {err}");

        // 3. Simulated PID reuse (creation time mismatch) fails closed
        let reused_sess = make_sess(1_700_100_005, &|_| policy::OwnerLivenessStatus::PidReused);
        assert_eq!(reused_sess.owner_alive(), Some(false));
        let err = reused_sess.validate_native_session_controls().unwrap_err();
        assert!(err.contains("reused"), "unexpected err: {err}");

        // 4. Unverifiable owner fails closed
        let unv_sess = make_sess(1_700_100_005, &|_| policy::OwnerLivenessStatus::Unverifiable);
        assert!(unv_sess.validate_native_session_controls().is_err());

        // 5. Emergency stop overrides active owner-bound session
        std::fs::write(&stop_file, "stop").unwrap();
        let stopped_sess = make_sess(1_700_100_005, &|_| policy::OwnerLivenessStatus::AliveVerified);
        assert!(stopped_sess.validate_native_session_controls().unwrap_err().contains("emergency stop"));
        std::fs::remove_file(&stop_file).unwrap();

        // 6. Conflicting owner_file + expires_file fails closed
        std::fs::write(&expires_file, "1700001800
").unwrap();
        let conflict = LocalOperatorSession::from_raw_with_owner_probe(
            Some("desktop"),
            Some("1"),
            None,
            Some(stop_file.to_str().unwrap()),
            None,
            Some(expires_file.to_str().unwrap()),
            Some(owner_file.to_str().unwrap()),
            None,
            None,
            Some("1"),
            1_700_000_000,
            &|_| policy::OwnerLivenessStatus::AliveVerified,
        );
        assert!(conflict.validate_native_session_controls().unwrap_err().contains("conflicting"));

        // 7. Malformed / zero-PID / unknown-field / missing owner marker fails closed
        for bad in [
            r#"{"version":1,"mode":"owner_bound","owner_pid":0,"owner_creation_time_100ns":1}"#,
            r#"{"version":1,"mode":"timed","owner_pid":123,"owner_creation_time_100ns":1}"#,
            r#"{"version":1,"mode":"owner_bound","owner_pid":123,"owner_creation_time_100ns":1,"extra":true}"#,
            "not-json",
        ] {
            std::fs::write(&owner_file, bad).unwrap();
            let bad_sess = make_sess(1_700_000_000, &|_| policy::OwnerLivenessStatus::AliveVerified);
            assert!(bad_sess.validate_native_session_controls().is_err(), "expected err for {bad}");
        }
        std::fs::remove_file(&owner_file).unwrap();
        let missing_sess = make_sess(1_700_000_000, &|_| policy::OwnerLivenessStatus::AliveVerified);
        assert!(missing_sess.validate_native_session_controls().is_err());

        // 8. Explicit timed mode remains supported for compatibility
        let timed_sess = LocalOperatorSession::from_raw_with_owner_probe(
            Some("desktop"),
            Some("1"),
            None,
            Some(stop_file.to_str().unwrap()),
            None,
            Some(expires_file.to_str().unwrap()),
            None,
            None,
            None,
            Some("1"),
            1_700_000_000,
            &|_| policy::OwnerLivenessStatus::AliveVerified,
        );
        assert_eq!(timed_sess.lifetime_mode, policy::SessionLifetimeMode::Timed);
        assert_eq!(timed_sess.remaining_secs(), Some(1800));
        assert!(timed_sess.validate_native_session_controls().is_ok());

        // 9. Native OS probe on Windows rejects wrong creation time for current PID (PID reuse)
        #[cfg(windows)]
        {
            let bogus_creation = policy::OwnerProcessIdentity {
                pid: std::process::id(),
                creation_time_100ns: 1,
                started_at: None,
            };
            assert_eq!(
                policy::verify_owner_process_liveness(&bogus_creation),
                policy::OwnerLivenessStatus::PidReused
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }


    #[test]
    fn uia_snapshot_element_refs_happy_path_and_fail_closed_gates() {
        use smh_windows_uia_patterns::snapshots::{
            now_epoch_ms, save_snapshot, SnapshotRefRecord, UiSnapshot, SNAPSHOT_SCHEMA_VERSION,
        };

        let mut backend = MockInputBackend::new(false, None);
        let sess = consented_session;
        let tmp_dir = std::env::temp_dir().join(format!(
            "smh_input_snap_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::env::set_var("SMH_UIA_SNAPSHOT_DIR", &tmp_dir);

        let now = now_epoch_ms();
        let sid = "snap_input_test_001";
        let snap = UiSnapshot {
            version: SNAPSHOT_SCHEMA_VERSION,
            owner: smh_windows_uia_patterns::snapshots::SNAPSHOT_OWNER_TAG.to_string(),
            snapshot_id: sid.to_string(),
            created_at_ms: now,
            expires_at_ms: now + 60_000,
            hwnd: 1002,
            pid: 4343,
            process_creation_time_100ns: 0,
            window_class: "SmhMockHiDpi".to_string(),
            scope_root: None,
            filtered: false,
            complete: true,
            truncated: false,
            timed_out: false,
            query_signature: None,
            refs: vec![
                SnapshotRefRecord {
                    ref_id: "e1".into(),
                    role: "Edit".into(),
                    name: Some("Draft Input".into()),
                    automation_id: Some("draft_box".into()),
                    runtime_id: Some(vec![42, 1001, 1]),
                    bounds_px: [2040, 180, 300, 36],
                    is_enabled: true,
                    focused: false,
                    toggle_state: None,
                    is_selected: None,
                    value_sha256: None,
                },
                SnapshotRefRecord {
                    ref_id: "e2".into(),
                    role: "Button".into(),
                    name: Some("Submit".into()),
                    automation_id: Some("submit_btn".into()),
                    runtime_id: Some(vec![42, 1001, 4]),
                    bounds_px: [2360, 180, 90, 36],
                    is_enabled: true,
                    focused: false,
                    toggle_state: None,
                    is_selected: None,
                    value_sha256: None,
                },
                SnapshotRefRecord {
                    ref_id: "e3".into(),
                    role: "CheckBox".into(),
                    name: Some("Enable Sync".into()),
                    automation_id: Some("sync_chk".into()),
                    runtime_id: Some(vec![42, 1001, 6]),
                    bounds_px: [2040, 280, 180, 28],
                    is_enabled: true,
                    focused: false,
                    toggle_state: None,
                    is_selected: None,
                    value_sha256: None,
                },
                SnapshotRefRecord {
                    ref_id: "e4".into(),
                    role: "RadioButton".into(),
                    name: Some("Option A".into()),
                    automation_id: Some("opt_a".into()),
                    runtime_id: Some(vec![42, 1001, 9]),
                    bounds_px: [2040, 360, 140, 28],
                    is_enabled: true,
                    focused: false,
                    toggle_state: None,
                    is_selected: None,
                    value_sha256: None,
                },
                SnapshotRefRecord {
                    ref_id: "e5".into(),
                    role: "Edit".into(),
                    name: Some("Draft Input".into()),
                    automation_id: Some("draft_box".into()),
                    runtime_id: Some(vec![99, 99, 99]), // stale runtime_id
                    bounds_px: [2040, 180, 300, 36],
                    is_enabled: true,
                    focused: false,
                    toggle_state: None,
                    is_selected: None,
                    value_sha256: None,
                },
                SnapshotRefRecord {
                    ref_id: "e6".into(),
                    role: "CheckBox".into(),
                    name: Some("Hidden Toggle".into()),
                    automation_id: Some("hidden_chk".into()),
                    runtime_id: Some(vec![42, 1001, 7]),
                    bounds_px: [2040, 320, 180, 28],
                    is_enabled: true,
                    focused: false,
                    toggle_state: None,
                    is_selected: None,
                    value_sha256: None,
                },
                SnapshotRefRecord {
                    ref_id: "e7".into(),
                    role: "Edit".into(),
                    name: Some("Password".into()),
                    automation_id: Some("pw_box".into()),
                    runtime_id: None,
                    bounds_px: [2040, 230, 300, 36],
                    is_enabled: true,
                    focused: false,
                    toggle_state: None,
                    is_selected: None,
                    value_sha256: None,
                },
                SnapshotRefRecord {
                    ref_id: "e8".into(),
                    role: "Button".into(),
                    name: Some("Submit".into()),
                    automation_id: None,
                    runtime_id: None, // ambiguous without automation_id/runtime_id
                    bounds_px: [0, 0, 0, 0],
                    is_enabled: true,
                    focused: false,
                    toggle_state: None,
                    is_selected: None,
                    value_sha256: None,
                },
            ],
        };
        save_snapshot(&tmp_dir, &snap, now).unwrap();

        // 1. Happy path: uia_set_value + observe by element_ref ("e1")
        let sv = handle_op(
            &mut backend,
            &sess,
            "uia_set_value",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "element_ref": { "snapshot_id": sid, "ref": "e1" },
                "value": "Ref-addressed draft",
                "observe": { "mode": "verify_value" }
            }),
        )
        .unwrap();
        assert_eq!(sv["mutated"], true);
        assert_eq!(sv["resolved_ref"]["ref"], "e1");
        assert_eq!(sv["resolved_ref"]["re_resolved_fresh"], true);
        assert_eq!(sv["observation"]["exact_match"], true);

        // 2. Happy path: uia_invoke + observe by element_ref ("@e2")
        let inv = handle_op(
            &mut backend,
            &sess,
            "uia_invoke",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "element_ref": { "snapshot_id": sid, "ref": "@e2" },
                "observe": { "mode": "window_summary", "max_nodes": 10 }
            }),
        )
        .unwrap();
        assert_eq!(inv["invoked"], true);
        assert_eq!(inv["resolved_ref"]["ref"], "e2");

        // 3. Happy path: uia_toggle by element_ref ("e3")
        let tog = handle_op(
            &mut backend,
            &sess,
            "uia_toggle",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "element_ref": { "snapshot_id": sid, "ref": "e3" }
            }),
        )
        .unwrap();
        assert_eq!(tog["toggled"], true);
        assert_eq!(tog["resolved_ref"]["ref"], "e3");

        // 4. Happy path: uia_select by element_ref ("e4")
        let sel = handle_op(
            &mut backend,
            &sess,
            "uia_select",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "element_ref": { "snapshot_id": sid, "ref": "e4" }
            }),
        )
        .unwrap();
        assert_eq!(sel["selected"], true);
        assert_eq!(sel["resolved_ref"]["ref"], "e4");

        // 5. Fail closed: stale runtime_id (e5), offscreen (e6), password (e7), ambiguous (e8)
        let ev_before = backend.events.len();
        assert!(handle_op(
            &mut backend,
            &sess,
            "uia_set_value",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "element_ref": { "snapshot_id": sid, "ref": "e5" },
                "value": "must fail stale"
            }),
        )
        .is_err());
        assert!(handle_op(
            &mut backend,
            &sess,
            "uia_toggle",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "element_ref": { "snapshot_id": sid, "ref": "e6" }
            }),
        )
        .is_err());
        assert!(handle_op(
            &mut backend,
            &sess,
            "uia_set_value",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "element_ref": { "snapshot_id": sid, "ref": "e7" },
                "value": "secret"
            }),
        )
        .is_err());
        let mut dup_btn = backend
            .uia_controls
            .iter()
            .find(|c| c.automation_id == "submit_btn")
            .unwrap()
            .clone();
        dup_btn.automation_id = "submit_btn_dup".into();
        dup_btn.runtime_id = Some(vec![42, 1001, 44]);
        backend.uia_controls.push(dup_btn);
        assert!(handle_op(
            &mut backend,
            &sess,
            "uia_invoke",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "element_ref": { "snapshot_id": sid, "ref": "e8" }
            }),
        )
        .is_err());
        backend.uia_controls.pop();
        // Mutually exclusive selector + element_ref rejected
        assert!(handle_op(
            &mut backend,
            &sess,
            "uia_invoke",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "selector": { "role": "Button", "automation_id": "submit_btn" },
                "element_ref": { "snapshot_id": sid, "ref": "e2" }
            }),
        )
        .is_err());
        assert_eq!(backend.events.len(), ev_before, "failed refs must never mutate");

        // 6. Refs are NEVER permission: unconsented session & preflight denial block BEFORE ref lookup
        let unconsented = || policy::LocalOperatorSession::from_raw(None, None, None, None, None, None, None, 1_000);
        assert!(handle_op(
            &mut backend,
            &unconsented,
            "uia_invoke",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "element_ref": { "snapshot_id": sid, "ref": "e2" }
            }),
        )
        .is_err());

        let desk_sess = consented_desktop_session;
        let denied = handle_op(
            &mut backend,
            &desk_sess,
            "uia_invoke",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "element_ref": { "snapshot_id": "snap_nonexistent_preflight_first", "ref": "e2" },
                "preflight": { "require_target_foreground": true }
            }),
        )
        .unwrap();
        assert_eq!(denied["denied"], true);
        assert_eq!(denied["mutated"], false);

        // 7. Target mismatch (wrong hwnd/pid), PID reuse (creation_time mismatch), expired snapshot
        let wrong_target = handle_op(
            &mut backend,
            &desk_sess,
            "uia_invoke",
            &json!({
                "target": { "hwnd": 1001, "expected_pid": 4242 },
                "element_ref": { "snapshot_id": sid, "ref": "e2" }
            }),
        )
        .unwrap_err();
        assert!(wrong_target.contains("bound to hwnd=1002"));

        let mut reused_snap = snap.clone();
        reused_snap.snapshot_id = "snap_pid_reused_002".into();
        reused_snap.process_creation_time_100ns = 123456789;
        save_snapshot(&tmp_dir, &reused_snap, now).unwrap();
        let reuse_err = handle_op(
            &mut backend,
            &sess,
            "uia_invoke",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "element_ref": { "snapshot_id": "snap_pid_reused_002", "ref": "e2" }
            }),
        )
        .unwrap_err();
        assert!(reuse_err.contains("process creation time"), "got: {reuse_err}");

        let mut exp_snap = snap.clone();
        exp_snap.snapshot_id = "snap_expired_003".into();
        exp_snap.expires_at_ms = 1;
        std::fs::write(
            tmp_dir.join("snap_expired_003.json"),
            serde_json::to_vec(&exp_snap).unwrap(),
        )
        .unwrap();
        let exp_err = handle_op(
            &mut backend,
            &sess,
            "uia_invoke",
            &json!({
                "target": { "hwnd": 1002, "expected_pid": 4343 },
                "element_ref": { "snapshot_id": "snap_expired_003", "ref": "e2" }
            }),
        )
        .unwrap_err();
        assert!(exp_err.contains("expired"), "got: {exp_err}");

        std::env::remove_var("SMH_UIA_SNAPSHOT_DIR");
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn step50b_expand_collapse_scroll_scroll_into_view_and_range_value_regressions() {
        let mut backend = MockInputBackend::new(false, None);
        let desk_sess = consented_desktop_session;

        // 1. ExpandCollapse: collapsed -> expanded -> collapsed
        let exp = handle_op(&mut backend, &desk_sess, "uia_expand_collapse", &json!({
            "target": { "hwnd": 1002, "expected_pid": 4343 },
            "selector": { "role": "ComboBox", "name": "Theme Selector", "automation_id": "theme_combo" },
            "action": "expand"
        })).unwrap();
        assert_eq!(exp["op"], "uia_expand_collapse");
        assert_eq!(exp["denied"], false);
        assert_eq!(exp["mutated"], true);
        assert_eq!(exp["state_before"], "collapsed");
        assert_eq!(exp["state_after"], "expanded");
        assert_eq!(exp["state_changed"], true);

        let col = handle_op(&mut backend, &desk_sess, "uia_expand_collapse", &json!({
            "target": { "hwnd": 1002, "expected_pid": 4343 },
            "selector": { "role": "ComboBox", "name": "Theme Selector", "automation_id": "theme_combo" },
            "action": "collapse"
        })).unwrap();
        assert_eq!(col["state_before"], "expanded");
        assert_eq!(col["state_after"], "collapsed");

        // LeafNode rejected
        let leaf_err = handle_op(&mut backend, &desk_sess, "uia_expand_collapse", &json!({
            "target": { "hwnd": 1002, "expected_pid": 4343 },
            "selector": { "role": "TreeItem", "name": "Leaf Entry", "automation_id": "leaf_item" },
            "action": "expand"
        })).unwrap_err();
        assert!(leaf_err.contains("leaf_node"));

        // Invalid action rejected
        let bad_act = handle_op(&mut backend, &desk_sess, "uia_expand_collapse", &json!({
            "target": { "hwnd": 1002, "expected_pid": 4343 },
            "selector": { "role": "ComboBox", "automation_id": "theme_combo" },
            "action": "toggle"
        })).unwrap_err();
        assert!(bad_act.contains("expand"));

        // 2. Scroll: vertical large_increment succeeds, horizontal fails (not horizontally scrollable)
        let scr = handle_op(&mut backend, &desk_sess, "uia_scroll", &json!({
            "target": { "hwnd": 1002, "expected_pid": 4343 },
            "selector": { "role": "Pane", "name": "Log Viewport", "automation_id": "log_scroll" },
            "vertical_amount": "large_increment"
        })).unwrap();
        assert_eq!(scr["op"], "uia_scroll");
        assert_eq!(scr["mutated"], true);
        assert_eq!(scr["state_before"]["vertical_scroll_percent"], 0.0);
        assert_eq!(scr["state_after"]["vertical_scroll_percent"], 25.0);
        assert_eq!(scr["state_changed"], true);

        let h_err = handle_op(&mut backend, &desk_sess, "uia_scroll", &json!({
            "target": { "hwnd": 1002, "expected_pid": 4343 },
            "selector": { "role": "Pane", "automation_id": "log_scroll" },
            "horizontal_amount": "small_increment"
        })).unwrap_err();
        assert!(h_err.contains("not horizontally scrollable"));

        let zero_err = handle_op(&mut backend, &desk_sess, "uia_scroll", &json!({
            "target": { "hwnd": 1002, "expected_pid": 4343 },
            "selector": { "role": "Pane", "automation_id": "log_scroll" }
        })).unwrap_err();
        assert!(zero_err.contains("no_amount"));

        // 3. ScrollIntoView: offscreen ListItem succeeds and transitions offscreen->visible
        let siv = handle_op(&mut backend, &desk_sess, "uia_scroll_into_view", &json!({
            "target": { "hwnd": 1002, "expected_pid": 4343 },
            "selector": { "role": "ListItem", "name": "Offscreen Row", "automation_id": "offscreen_row" }
        })).unwrap();
        assert_eq!(siv["op"], "uia_scroll_into_view");
        let bad_realize = handle_op(&mut backend, &desk_sess, "uia_realize_item", &json!({
            "target": { "hwnd": 1001, "expected_pid": 4242 },
            "selector": { "name": "OffscreenRow" }
        }));
        assert!(bad_realize.unwrap_err().contains("container_selector"));
        let bad_sel = handle_op(&mut backend, &desk_sess, "uia_realize_item", &json!({
            "target": { "hwnd": 1001, "expected_pid": 4242 },
            "container_selector": { "role": "List" },
            "selector": { "role": "ListItem" }
        }));
        assert!(bad_sel.unwrap_err().contains("selector.name or selector.automation_id"));
        assert_eq!(siv["mutated"], true);
        assert_eq!(siv["is_offscreen_before"], true);
        assert_eq!(siv["is_offscreen_after"], false);
        assert_eq!(siv["visibility_or_bounds_changed"], true);

        // 4. RangeValue: valid set succeeds, out-of-bounds rejected, read-only rejected
        let rv = handle_op(&mut backend, &desk_sess, "uia_set_range_value", &json!({
            "target": { "hwnd": 1002, "expected_pid": 4343 },
            "selector": { "role": "Slider", "name": "Volume", "automation_id": "volume_slider" },
            "value": 75.5
        })).unwrap();
        assert_eq!(rv["op"], "uia_set_range_value");
        assert_eq!(rv["mutated"], true);
        assert_eq!(rv["state_before"]["value"], 50.0);
        assert_eq!(rv["state_after"]["value"], 75.5);
        assert_eq!(rv["matches_target"], true);

        let oob = handle_op(&mut backend, &desk_sess, "uia_set_range_value", &json!({
            "target": { "hwnd": 1002, "expected_pid": 4343 },
            "selector": { "role": "Slider", "automation_id": "volume_slider" },
            "value": 150.0
        })).unwrap_err();
        assert!(oob.contains("outside"));

        let ro = handle_op(&mut backend, &desk_sess, "uia_set_range_value", &json!({
            "target": { "hwnd": 1002, "expected_pid": 4343 },
            "selector": { "role": "ProgressBar", "automation_id": "build_progress" },
            "value": 60.0
        })).unwrap_err();
        assert!(ro.contains("read-only"));

        // Unsupported pattern + stale PID + preflight denial
        let unsup = handle_op(&mut backend, &desk_sess, "uia_set_range_value", &json!({
            "target": { "hwnd": 1002, "expected_pid": 4343 },
            "selector": { "role": "Button", "name": "Submit", "automation_id": "submit_btn" },
            "value": 10.0
        })).unwrap_err();
        assert!(unsup.contains("RangeValuePattern"));

        let stale = handle_op(&mut backend, &desk_sess, "uia_expand_collapse", &json!({
            "target": { "hwnd": 1002, "expected_pid": 9999 },
            "selector": { "role": "ComboBox", "automation_id": "theme_combo" },
            "action": "expand"
        })).unwrap_err();
        assert!(stale.contains("pid mismatch"));

        let denied = handle_op(&mut backend, &desk_sess, "uia_set_range_value", &json!({
            "target": { "hwnd": 1002, "expected_pid": 4343 },
            "selector": { "role": "Slider", "automation_id": "volume_slider" },
            "value": 25.0,
            "preflight": { "require_target_foreground": true }
        })).unwrap();
        assert_eq!(denied["denied"], true);
        assert_eq!(denied["mutated"], false);
    }
}
