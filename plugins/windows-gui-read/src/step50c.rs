//! STEP-50C: Read-only precise element discovery (`find_element`), target-fenced
//! element capture (`capture_element`), and explicitly bounded UI-state waits
//! (`wait_for_ui_state`).
//!
//! All operations here are strictly read-only: zero input mutation, zero focus
//! changes, zero background watchers, zero autonomous retries, and zero semantic
//! decisions.

use crate::uia::{
    self, InspectControlStateRequest, InspectWindowOptions, UiTextNode, UiaControlSelector,
    UiaRootSelector, VerifyControlValueRequest,
};
use crate::win32::{GuiBackend, RectPx, WindowInfo};
use crate::{enforce_window_scope_with_env, handle_capture, parse_selector_or_element_ref};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use smh_windows_uia_patterns::snapshots::{
    default_snapshot_dir, generate_snapshot_id, now_epoch_ms, query_process_creation_time_100ns,
    save_snapshot, SnapshotQuerySignature, SnapshotRefRecord, UiSnapshot, DEFAULT_SNAPSHOT_TTL_MS,
    MAX_SNAPSHOT_TTL_MS, MIN_SNAPSHOT_TTL_MS, SNAPSHOT_OWNER_TAG, SNAPSHOT_SCHEMA_VERSION,
};
use std::env;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

pub const DEFAULT_FIND_MAX_CANDIDATES: usize = 5;
pub const HARD_FIND_MAX_CANDIDATES: usize = 10;
pub const HARD_CAPTURE_PADDING_PX: u32 = 64;

pub const DEFAULT_WAIT_TIMEOUT_MS: u64 = 2_000;
pub const MIN_WAIT_TIMEOUT_MS: u64 = 100;
pub const HARD_WAIT_TIMEOUT_MS: u64 = 10_000;
pub const DEFAULT_WAIT_INTERVAL_MS: u64 = 150;
pub const MIN_WAIT_INTERVAL_MS: u64 = 50;
pub const HARD_WAIT_INTERVAL_MS: u64 = 1_000;
pub const DEFAULT_WAIT_MAX_ATTEMPTS: usize = 20;
pub const HARD_WAIT_MAX_ATTEMPTS: usize = 50;
pub const DEFAULT_WAIT_PER_ATTEMPT_TIMEOUT_MS: u64 = 1_000;
pub const MIN_WAIT_PER_ATTEMPT_TIMEOUT_MS: u64 = 200;
pub const HARD_WAIT_PER_ATTEMPT_TIMEOUT_MS: u64 = 3_000;

const WAIT_BLOCKING_CAVEAT: &str = "Individual Win32 UIA COM calls are synchronous and cannot be preempted mid-call; wall-clock timeout is enforced between attempts and bounded externally by the SMH plugin RPC timeout.";
const CAPTURE_NON_ATOMIC_RACE_NOTE: &str = "Target HWND, PID, process creation time (when available), window class name, and window bounds are rechecked immediately before window-only GDI capture; Win32 has no atomic verify-and-capture syscall, so a sub-millisecond OS move/close race remains theoretically possible.";
pub const MIN_NEW_ATTEMPT_BUDGET_MS: u64 = uia::MIN_TIMEOUT_MS;

pub(crate) fn parse_target_hwnd_pid(args: &Value, op_name: &str) -> Result<(u64, u32), String> {
    let target_obj = args.get("target").and_then(Value::as_object);
    let hwnd = args
        .get("hwnd")
        .or_else(|| target_obj.and_then(|t| t.get("hwnd")))
        .and_then(Value::as_u64)
        .filter(|&v| v > 0)
        .ok_or_else(|| {
            format!("{op_name} requires positive integer hwnd (top-level or under target.hwnd)")
        })?;
    let expected_pid = args
        .get("expected_pid")
        .or_else(|| target_obj.and_then(|t| t.get("expected_pid")))
        .and_then(Value::as_u64)
        .filter(|&v| v > 0 && v <= u32::MAX as u64)
        .map(|v| v as u32)
        .ok_or_else(|| {
            format!(
                "{op_name} requires positive 32-bit integer expected_pid (top-level or under target.expected_pid)"
            )
        })?;

    let scope_env = env::var("SMH_GUI_INPUT_SCOPE").ok();
    let allowed_hwnd_env = env::var("SMH_GUI_INPUT_ALLOWED_HWND").ok();
    let allowed_pid_env = env::var("SMH_GUI_INPUT_ALLOWED_PID").ok();
    let scope_pid = enforce_window_scope_with_env(
        hwnd,
        scope_env.as_deref(),
        allowed_hwnd_env.as_deref(),
        allowed_pid_env.as_deref(),
    )?;
    if let Some(sp) = scope_pid {
        if sp != expected_pid {
            return Err(format!(
                "expected_pid {expected_pid} is outside single_window scope (allowed pid {sp})"
            ));
        }
    }
    Ok((hwnd, expected_pid))
}

fn parse_optional_root_selector(args: &Value) -> Result<Option<UiaRootSelector>, String> {
    let root_obj = args.get("root").and_then(Value::as_object);
    let role = args
        .get("root_role")
        .or_else(|| root_obj.and_then(|r| r.get("role")))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let name = args
        .get("root_name")
        .or_else(|| root_obj.and_then(|r| r.get("name")))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let automation_id = args
        .get("root_automation_id")
        .or_else(|| root_obj.and_then(|r| r.get("automation_id")))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if role.is_none() && (name.is_some() || automation_id.is_some()) {
        return Err("root container scope requires non-empty 'root_role' (or 'root.role')".into());
    }
    Ok(role.map(|r| UiaRootSelector {
        role: r,
        name,
        automation_id,
    }))
}

#[derive(Debug, Clone)]
struct FindSelector {
    role: Option<String>,
    name: Option<String>,
    name_contains: Option<String>,
    automation_id: Option<String>,
    expected_bounds_px: Option<RectPx>,
}

fn parse_find_selector(args: &Value) -> Result<FindSelector, String> {
    let sel = args
        .get("selector")
        .and_then(Value::as_object)
        .ok_or_else(|| "find_element requires a 'selector' object".to_string())?;

    let opt_str = |key: &str| -> Result<Option<String>, String> {
        match sel.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => {
                let s = v
                    .as_str()
                    .ok_or_else(|| format!("selector.{key} must be a string"))?
                    .trim();
                if s.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(s.to_string()))
                }
            }
        }
    };

    let role = opt_str("role")?;
    let name = opt_str("name")?;
    let name_contains = opt_str("name_contains")?;
    let automation_id = opt_str("automation_id")?;
    let expected_bounds_px = match sel.get("expected_bounds_px") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let rect: RectPx = serde_json::from_value(v.clone())
                .map_err(|e| format!("invalid selector.expected_bounds_px: {e}"))?;
            if rect.width == 0 || rect.height == 0 {
                return Err("selector.expected_bounds_px must have positive width and height".into());
            }
            Some(rect)
        }
    };

    if role.is_none() && name.is_none() && name_contains.is_none() && automation_id.is_none() {
        return Err(
            "find_element selector requires at least one of 'role', 'name', 'name_contains', or 'automation_id'"
                .to_string(),
        );
    }

    Ok(FindSelector {
        role,
        name,
        name_contains,
        automation_id,
        expected_bounds_px,
    })
}

fn node_matches_find_selector(node: &UiTextNode, sel: &FindSelector) -> bool {
    if let Some(ref role) = sel.role {
        if !node.role.eq_ignore_ascii_case(role) {
            return false;
        }
    }
    if let Some(ref exact_name) = sel.name {
        if node.name.trim() != exact_name.as_str() {
            return false;
        }
    }
    if let Some(ref needle) = sel.name_contains {
        if !node
            .name
            .to_ascii_lowercase()
            .contains(&needle.to_ascii_lowercase())
        {
            return false;
        }
    }
    if let Some(ref aid) = sel.automation_id {
        if node.automation_id.as_deref() != Some(aid.as_str()) {
            return false;
        }
    }
    if let Some(ref bounds) = sel.expected_bounds_px {
        if &node.bounds_px != bounds {
            return false;
        }
    }
    true
}

fn compact_node_json(node: &UiTextNode, ref_override: Option<&str>) -> Value {
    let mut obj = serde_json::Map::new();
    if let Some(r) = ref_override.or(node.ref_id.as_deref()) {
        obj.insert("ref".into(), json!(r));
    }
    obj.insert("role".into(), json!(node.role));
    if !node.name.is_empty() {
        obj.insert("name".into(), json!(node.name));
    }
    if let Some(ref aid) = node.automation_id {
        if !aid.is_empty() {
            obj.insert("automation_id".into(), json!(aid));
        }
    }
    if let Some(ref val) = node.value {
        obj.insert("value".into(), json!(val));
    }
    obj.insert("bounds_px".into(), json!(node.bounds_px));
    obj.insert("enabled".into(), json!(node.enabled));
    obj.insert("focused".into(), json!(node.focused));
    if let Some(ref ts) = node.toggle_state {
        obj.insert("toggle_state".into(), json!(ts));
    }
    if let Some(sel) = node.is_selected {
        obj.insert("is_selected".into(), json!(sel));
    }
    if let Some(ref ec) = node.expand_collapse_state {
        obj.insert("expand_collapse_state".into(), json!(ec));
    }
    if let Some(rv) = node.range_value {
        obj.insert("range_value".into(), json!(rv));
    }
    Value::Object(obj)
}
pub(crate) fn handle_find_element(
    backend: &dyn GuiBackend,
    args: &Value,
) -> Result<Value, String> {
    let (hwnd, expected_pid) = parse_target_hwnd_pid(args, "find_element")?;
    let selector = parse_find_selector(args)?;
    let root_selector = parse_optional_root_selector(args)?;

    let include_ref = match args.get("include_ref") {
        None | Some(Value::Null) => false,
        Some(v) => v.as_bool().ok_or("include_ref must be boolean")?,
    };
    let include_control_states = match args.get("include_control_states") {
        None | Some(Value::Null) => false,
        Some(v) => v
            .as_bool()
            .ok_or("include_control_states must be boolean")?,
    };
    let use_cache = match args.get("use_cache") {
        None | Some(Value::Null) => false,
        Some(v) => v.as_bool().ok_or("use_cache must be boolean")?,
    };
    let virtualized_lookup = match args.get("virtualized_lookup") {
        None | Some(Value::Null) => false,
        Some(v) => v.as_bool().ok_or("virtualized_lookup must be boolean")?,
    };
    let timeout_ms = match args.get("timeout_ms") {
        None | Some(Value::Null) => uia::DEFAULT_TIMEOUT_MS,
        Some(v) => {
            let ms = v.as_u64().ok_or("timeout_ms must be integer")?;
            if !(uia::MIN_TIMEOUT_MS..=uia::HARD_TIMEOUT_MS).contains(&ms) {
                return Err(format!(
                    "timeout_ms must be within {}..={}",
                    uia::MIN_TIMEOUT_MS,
                    uia::HARD_TIMEOUT_MS
                ));
            }
            ms
        }
    };
    let max_candidates = match args.get("max_candidates") {
        None | Some(Value::Null) => DEFAULT_FIND_MAX_CANDIDATES,
        Some(v) => {
            let n = v.as_u64().ok_or("max_candidates must be integer")? as usize;
            if n == 0 || n > HARD_FIND_MAX_CANDIDATES {
                return Err(format!(
                    "max_candidates must be within 1..={HARD_FIND_MAX_CANDIDATES}"
                ));
            }
            n
        }
    };
    let snapshot_ttl_ms = match args.get("snapshot_ttl_ms") {
        None | Some(Value::Null) => DEFAULT_SNAPSHOT_TTL_MS,
        Some(v) => {
            let ms = v.as_u64().ok_or("snapshot_ttl_ms must be integer")?;
            if !(MIN_SNAPSHOT_TTL_MS..=MAX_SNAPSHOT_TTL_MS).contains(&ms) {
                return Err(format!(
                    "snapshot_ttl_ms must be within {MIN_SNAPSHOT_TTL_MS}..={MAX_SNAPSHOT_TTL_MS}"
                ));
            }
            ms
        }
    };
    let legacy_mode = match args.get("legacy_mode") {
        None | Some(Value::Null) => crate::msaa::LegacyMode::Off,
        Some(v) => {
            let raw = v
                .as_str()
                .ok_or("legacy_mode must be a string ('off', 'msaa_fallback', or 'msaa_only')")?;
            crate::msaa::LegacyMode::parse(raw)?
        }
    };
    let explicit_control_hwnd = match args.get("control_hwnd") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_u64()
                .filter(|&h| h > 0)
                .ok_or("control_hwnd must be a positive integer")?,
        ),
    };
    if legacy_mode == crate::msaa::LegacyMode::Off {
        if let Some(ch) = explicit_control_hwnd {
            if ch != hwnd {
                return Err(
                    "control_hwnd is only supported when legacy_mode is 'msaa_fallback' or 'msaa_only'"
                        .into(),
                );
            }
        }
    }
    let control_hwnd = explicit_control_hwnd.unwrap_or(hwnd);
    let legacy_max_nodes = match args.get("legacy_max_nodes") {
        None | Some(Value::Null) => crate::msaa::DEFAULT_MSAA_MAX_NODES,
        Some(v) => {
            let n = v.as_u64().ok_or("legacy_max_nodes must be integer")? as usize;
            if n == 0 || n > crate::msaa::HARD_MSAA_MAX_NODES {
                return Err(format!(
                    "legacy_max_nodes must be within 1..={}",
                    crate::msaa::HARD_MSAA_MAX_NODES
                ));
            }
            n
        }
    };
    let include_offscreen = match args.get("include_offscreen") {
        None | Some(Value::Null) => false,
        Some(v) => v.as_bool().ok_or("include_offscreen must be boolean")?,
    };

    let format_msaa_response = |msaa_res: crate::msaa::MsaaQueryResult,
                                window_meta: Option<&WindowInfo>,
                                uia_initial_status: Option<&str>|
     -> Value {
        let (status, found, match_count, element_val, candidates_val, reason_key, reason_val) =
            match msaa_res.outcome {
                crate::msaa::MsaaOutcome::Unique(node) => (
                    "unique",
                    true,
                    1usize,
                    Some(json!(node)),
                    None,
                    None,
                    None,
                ),
                crate::msaa::MsaaOutcome::Ambiguous(nodes) => {
                    let count = nodes.len();
                    let preview: Vec<Value> =
                        nodes.into_iter().take(max_candidates).map(|n| json!(n)).collect();
                    ("ambiguous", false, count, None, Some(preview), None, None)
                }
                crate::msaa::MsaaOutcome::NotFound => {
                    ("not_found", false, 0usize, None, None, None, None)
                }
                crate::msaa::MsaaOutcome::Unsupported { reason } => (
                    "unsupported",
                    false,
                    0usize,
                    None,
                    None,
                    Some("unsupported_reason"),
                    Some(reason),
                ),
                crate::msaa::MsaaOutcome::Incomplete {
                    reason,
                    partial_matches,
                } => {
                    let count = partial_matches.len();
                    let preview: Vec<Value> = partial_matches
                        .into_iter()
                        .take(max_candidates)
                        .map(|n| json!(n))
                        .collect();
                    (
                        "incomplete",
                        false,
                        count,
                        None,
                        if preview.is_empty() {
                            None
                        } else {
                            Some(preview)
                        },
                        Some("incomplete_reason"),
                        Some(reason),
                    )
                }
            };
        let is_complete = matches!(status, "unique" | "ambiguous" | "not_found");
        let mut out = json!({
            "backend": backend.backend_kind(),
            "provider_used": "msaa",
            "legacy_mode": legacy_mode.as_str(),
            "legacy_fallback_attempted": true,
            "coordinate_space": "physical_pixels",
            "status": status,
            "found": found,
            "match_count": match_count,
            "complete": is_complete,
            "truncated": !is_complete && status == "incomplete",
            "timed_out": reason_val.as_deref() == Some("timeout_exceeded"),
            "redacted_password_nodes": msaa_res.usage.redacted_password_nodes,
            "elapsed_ms": msaa_res.usage.elapsed_ms,
            "legacy_usage": msaa_res.usage,
            "deadline_caveat": crate::msaa::MSAA_DEADLINE_CAVEAT,
        });
        if let Some(obj) = out.as_object_mut() {
            if let Some(w) = window_meta {
                obj.insert("window".into(), json!(w));
            } else {
                obj.insert(
                    "window".into(),
                    json!({ "hwnd": hwnd, "control_hwnd": control_hwnd, "pid": expected_pid }),
                );
            }
            if let Some(el) = element_val {
                obj.insert("element".into(), el);
                if include_ref {
                    obj.insert(
                        "ref_unsupported_reason".into(),
                        json!("msaa_child_id_not_actionable"),
                    );
                }
            }
            if let Some(cands) = candidates_val {
                obj.insert("candidates".into(), json!(cands));
            }
            if let (Some(k), Some(v)) = (reason_key, reason_val) {
                obj.insert(k.into(), json!(v));
            }
            if let Some(prev) = uia_initial_status {
                obj.insert("uia_initial_status".into(), json!(prev));
            }
        }
        out
    };

    let msaa_limits = crate::msaa::MsaaLimits {
        max_nodes: legacy_max_nodes,
        timeout_ms: timeout_ms.min(crate::msaa::HARD_MSAA_TIMEOUT_MS),
        ..crate::msaa::MsaaLimits::default()
    };
    let msaa_selector = crate::msaa::MsaaSelector {
        role: selector.role.clone(),
        name: selector.name.clone(),
        name_contains: selector.name_contains.clone(),
        expected_bounds_px: selector.expected_bounds_px.clone(),
        include_offscreen,
    };

    if virtualized_lookup {
        if legacy_mode == crate::msaa::LegacyMode::MsaaOnly {
            return Err("virtualized_lookup is not supported with legacy_mode='msaa_only'".into());
        }
        if root_selector.is_none() {
            return Err("virtualized_lookup requires explicit 'root' container selector targeting the ItemContainer".into());
        }
        if selector.name.is_none() && selector.automation_id.is_none() {
            return Err("virtualized_lookup requires exact selector.name or selector.automation_id".into());
        }
    }

    if legacy_mode == crate::msaa::LegacyMode::MsaaOnly {
        if selector.automation_id.is_some() || root_selector.is_some() {
            return Ok(format_msaa_response(
                crate::msaa::MsaaQueryResult {
                    outcome: crate::msaa::MsaaOutcome::Unsupported {
                        reason: "msaa_does_not_support_automation_id_or_root_scope".into(),
                    },
                    usage: crate::msaa::MsaaUsage {
                        target_hwnd: control_hwnd,
                        target_pid: expected_pid,
                        inspected_nodes: 0,
                        metered_calls: 0,
                        name_bytes_read: 0,
                        redacted_password_nodes: 0,
                        elapsed_ms: 0,
                    },
                },
                None,
                None,
            ));
        }
        let msaa_res = crate::msaa::query_msaa_control(
            hwnd,
            control_hwnd,
            expected_pid,
            &msaa_selector,
            &msaa_limits,
        );
        return Ok(format_msaa_response(msaa_res, None, None));
    }

    let prefilter_name = selector
        .name_contains
        .clone()
        .or_else(|| selector.name.clone());
    let opts = InspectWindowOptions {
        expected_pid: Some(expected_pid),
        max_nodes: uia::HARD_MAX_NODES,
        max_text_chars: uia::DEFAULT_MAX_TEXT_CHARS,
        max_total_chars: uia::HARD_MAX_TOTAL_CHARS,
        timeout_ms,
        include_offscreen,
        include_control_states,
        include_refs: true,
        interactive_only: false,
        roles: selector.role.clone().into_iter().collect(),
        name_contains: prefilter_name,
        automation_id: selector.automation_id.clone(),
        root_selector: root_selector.clone(),
        use_cache,
    };

    let inspection = backend.inspect_window_text(hwnd, &opts)?;
    let matches: Vec<&UiTextNode> = inspection
        .nodes
        .iter()
        .filter(|n| node_matches_find_selector(n, &selector))
        .collect();
    let incomplete = inspection.stats.truncated || inspection.stats.timed_out;

    let mut legacy_skipped_reason: Option<&'static str> = None;
    if legacy_mode == crate::msaa::LegacyMode::MsaaFallback {
        if matches.is_empty() && !incomplete && inspection.stats.redacted_password_nodes == 0 {
            if selector.automation_id.is_some() || root_selector.is_some() {
                legacy_skipped_reason = Some("msaa_does_not_support_automation_id_or_root_scope");
            } else if backend.backend_kind() == "mock_synthetic" {
                legacy_skipped_reason = Some("mock_backend_no_native_msaa");
            } else {
                let msaa_res = crate::msaa::query_msaa_control(
                    hwnd,
                    control_hwnd,
                    expected_pid,
                    &msaa_selector,
                    &msaa_limits,
                );
                return Ok(format_msaa_response(
                    msaa_res,
                    Some(&inspection.window),
                    Some("not_found"),
                ));
            }
        } else if incomplete {
            legacy_skipped_reason = Some("uia_incomplete_fail_closed");
        } else if inspection.stats.redacted_password_nodes > 0 {
            legacy_skipped_reason = Some("uia_redacted_password_fail_closed");
        }
    }

    let mut virtualized_lookup_attempted = false;
    let mut virtualized_lookup_status: Option<String> = None;
    if virtualized_lookup
        && matches.is_empty()
        && !incomplete
        && inspection.stats.redacted_password_nodes == 0
    {
        virtualized_lookup_attempted = true;
        if backend.backend_kind() == "mock_synthetic" {
            virtualized_lookup_status = Some("unsupported_on_mock".to_string());
        } else if let Some(ref rs) = root_selector {
            let container_sel = crate::uia::UiaControlSelector {
                role: rs.role.clone(),
                name: rs.name.clone(),
                automation_id: rs.automation_id.clone(),
                expected_bounds_px: None,
                expected_runtime_id: None,
            };
            let (prop_id, prop_val) = if let Some(ref aid) = selector.automation_id {
                (smh_windows_uia_patterns::UIA_AUTOMATION_ID_PROPERTY_ID, aid.as_str())
            } else {
                (
                    smh_windows_uia_patterns::UIA_NAME_PROPERTY_ID,
                    selector.name.as_deref().unwrap_or(""),
                )
            };
            let vres = crate::uia::find_virtualized_item_uia(
                &inspection.window,
                &container_sel,
                prop_id,
                prop_val,
                timeout_ms,
            )?;
            match vres.outcome {
                crate::uia::VirtualizedLookupOutcome::Placeholder(info) => {
                    let mut out = json!({
                        "backend": backend.backend_kind(),
                        "coordinate_space": "physical_pixels",
                        "window": inspection.window,
                        "status": "virtualized_placeholder",
                        "found": true,
                        "match_count": 1,
                        "actionable": false,
                        "realize_required": true,
                        "virtualized_lookup_attempted": true,
                        "virtualized_lookup_status": "placeholder_found",
                        "complete": true,
                        "truncated": false,
                        "timed_out": false,
                        "total_descendants": inspection.stats.total_descendants,
                        "redacted_password_nodes": 0,
                        "elapsed_ms": inspection.stats.elapsed_ms.saturating_add(vres.elapsed_ms),
                        "element": info,
                    });
                    if include_ref {
                        if let Some(obj) = out.as_object_mut() {
                            obj.insert(
                                "ref_unsupported_reason".into(),
                                json!("virtualized_placeholder_requires_explicit_realize"),
                            );
                        }
                    }
                    return Ok(out);
                }
                crate::uia::VirtualizedLookupOutcome::Ambiguous { match_count_lower_bound } => {
                    return Ok(json!({
                        "backend": backend.backend_kind(),
                        "coordinate_space": "physical_pixels",
                        "window": inspection.window,
                        "status": "ambiguous",
                        "found": false,
                        "match_count": match_count_lower_bound,
                        "actionable": false,
                        "virtualized_lookup_attempted": true,
                        "virtualized_lookup_status": "ambiguous",
                        "complete": true,
                        "truncated": false,
                        "timed_out": false,
                        "total_descendants": inspection.stats.total_descendants,
                        "redacted_password_nodes": 0,
                        "elapsed_ms": inspection.stats.elapsed_ms.saturating_add(vres.elapsed_ms),
                    }));
                }
                crate::uia::VirtualizedLookupOutcome::RedactedPassword => {
                    return Ok(json!({
                        "backend": backend.backend_kind(),
                        "coordinate_space": "physical_pixels",
                        "window": inspection.window,
                        "status": "redacted",
                        "found": false,
                        "match_count": 0,
                        "actionable": false,
                        "virtualized_lookup_attempted": true,
                        "virtualized_lookup_status": "redacted_password",
                        "complete": true,
                        "truncated": false,
                        "timed_out": false,
                        "total_descendants": inspection.stats.total_descendants,
                        "redacted_password_nodes": 1,
                        "elapsed_ms": inspection.stats.elapsed_ms.saturating_add(vres.elapsed_ms),
                    }));
                }
                crate::uia::VirtualizedLookupOutcome::NotFound => {
                    virtualized_lookup_status = Some("not_found".to_string());
                }
                crate::uia::VirtualizedLookupOutcome::Unsupported { reason } => {
                    virtualized_lookup_status = Some(format!("unsupported: {reason}"));
                }
            }
        }
    }

    let (status, found, element_val, candidates_val, snapshot_meta) =
        if matches.len() == 1 && !incomplete {
            let node = matches[0];
            let mut snap_meta = None;
            let mut assigned_ref: Option<&str> = None;
            if include_ref {
                let now_ms = now_epoch_ms();
                let snapshot_id = generate_snapshot_id(now_ms);
                let expires_at_ms = now_ms.saturating_add(snapshot_ttl_ms);
                let proc_creation = if backend.backend_kind() == "mock_synthetic" {
                    0
                } else {
                    query_process_creation_time_100ns(inspection.window.pid).unwrap_or(0)
                };
                let value_sha256 = node.value.as_deref().map(|v| {
                    let mut h = Sha256::new();
                    h.update(v.as_bytes());
                    format!("{:x}", h.finalize())
                });
                let rec = SnapshotRefRecord {
                    ref_id: "e1".to_string(),
                    role: node.role.clone(),
                    name: if node.name.is_empty() {
                        None
                    } else {
                        Some(node.name.clone())
                    },
                    automation_id: node.automation_id.clone(),
                    runtime_id: node.runtime_id.clone(),
                    bounds_px: [
                        node.bounds_px.x,
                        node.bounds_px.y,
                        node.bounds_px.width as i32,
                        node.bounds_px.height as i32,
                    ],
                    is_enabled: node.enabled,
                    focused: node.focused,
                    toggle_state: node.toggle_state.clone(),
                    is_selected: node.is_selected,
                    value_sha256,
                };
                let query_sig = SnapshotQuerySignature {
                    include_offscreen,
                    include_control_states,
                    interactive_only: false,
                    roles: opts.roles.clone(),
                    name_contains: opts.name_contains.clone(),
                    automation_id: opts.automation_id.clone(),
                    root_selector: inspection.stats.scoped_root.clone(),
                    max_nodes: 1,
                    max_text_chars: opts.max_text_chars,
                    max_total_chars: opts.max_total_chars,
                }
                .canonicalize();
                let snap = UiSnapshot {
                    version: SNAPSHOT_SCHEMA_VERSION,
                    owner: SNAPSHOT_OWNER_TAG.to_string(),
                    snapshot_id: snapshot_id.clone(),
                    created_at_ms: now_ms,
                    expires_at_ms,
                    hwnd: inspection.window.hwnd,
                    pid: inspection.window.pid,
                    process_creation_time_100ns: proc_creation,
                    window_class: inspection.window.class_name.clone(),
                    scope_root: inspection.stats.scoped_root.clone(),
                    filtered: true,
                    complete: inspection.stats.complete,
                    truncated: inspection.stats.truncated,
                    timed_out: inspection.stats.timed_out,
                    query_signature: Some(query_sig),
                    refs: vec![rec],
                };
                save_snapshot(&default_snapshot_dir(), &snap, now_ms)?;
                assigned_ref = Some("e1");
                snap_meta = Some((snapshot_id, expires_at_ms));
            }
            (
                "unique",
                true,
                Some(compact_node_json(node, assigned_ref)),
                None,
                snap_meta,
            )
        } else if matches.len() > 1 {
            let preview: Vec<Value> = matches
                .iter()
                .take(max_candidates)
                .map(|n| compact_node_json(n, None))
                .collect();
            ("ambiguous", false, None, Some(preview), None)
        } else if incomplete {
            let preview: Vec<Value> = matches
                .iter()
                .take(max_candidates)
                .map(|n| compact_node_json(n, None))
                .collect();
            (
                "incomplete",
                false,
                None,
                if preview.is_empty() {
                    None
                } else {
                    Some(preview)
                },
                None,
            )
        } else {
            ("not_found", false, None, None, None)
        };

    let mut out = json!({
        "backend": backend.backend_kind(),
        "coordinate_space": "physical_pixels",
        "window": inspection.window,
        "status": status,
        "found": found,
        "match_count": matches.len(),
        "complete": inspection.stats.complete,
        "truncated": inspection.stats.truncated,
        "timed_out": inspection.stats.timed_out,
        "total_descendants": inspection.stats.total_descendants,
        "redacted_password_nodes": inspection.stats.redacted_password_nodes,
        "elapsed_ms": inspection.stats.elapsed_ms,
    });
    if let Some(obj) = out.as_object_mut() {
        if virtualized_lookup_attempted {
            obj.insert("virtualized_lookup_attempted".into(), json!(true));
            if let Some(vs) = virtualized_lookup_status {
                obj.insert("virtualized_lookup_status".into(), json!(vs));
            }
        }
        if status == "not_found" && inspection.stats.total_descendants == 0 {
            obj.insert(
                "sparse_tree_warning".into(),
                json!("zero_descendants_observed_view_may_be_unmaterialized"),
            );
        }
        if legacy_mode != crate::msaa::LegacyMode::Off {
            obj.insert("provider_used".into(), json!("uia"));
            obj.insert("legacy_mode".into(), json!(legacy_mode.as_str()));
            obj.insert("legacy_fallback_attempted".into(), json!(false));
            if let Some(reason) = legacy_skipped_reason {
                obj.insert("legacy_fallback_skipped_reason".into(), json!(reason));
            }
        }
        if let Some(el) = element_val {
            obj.insert("element".into(), el);
        }
        if let Some(cands) = candidates_val {
            obj.insert("candidates".into(), json!(cands));
        }
        if let Some((sid, exp)) = snapshot_meta {
            obj.insert("snapshot_id".into(), json!(sid));
            obj.insert("snapshot_expires_at_ms".into(), json!(exp));
            obj.insert(
                "element_ref".into(),
                json!({ "snapshot_id": sid, "ref": "e1" }),
            );
        }
        if let Some(sr) = inspection.stats.scoped_root {
            obj.insert("scoped_root".into(), json!(sr));
        }
        if let Some(cm) = inspection.stats.cache_mode {
            obj.insert("cache_mode".into(), json!(cm));
        }
        if let Some(pt) = inspection.stats.phase_timings_ms {
            obj.insert("phase_timings_ms".into(), json!(pt));
        }
    }
    Ok(out)
}
/// Computes an explicit padded element crop clamped strictly inside the validated
/// target window's physical-pixel bounds. Uses signed 64-bit arithmetic to support
/// negative multi-monitor origins and mixed-DPI coordinates without overflow.
/// Fails closed if the element has zero dimensions or does not intersect the target window.
pub(crate) fn clamp_padded_element_crop(
    window_bounds: &RectPx,
    element_bounds: &RectPx,
    padding_px: u32,
) -> Result<RectPx, String> {
    if window_bounds.width == 0 || window_bounds.height == 0 {
        return Err("target window has zero dimensions".into());
    }
    if element_bounds.width == 0 || element_bounds.height == 0 {
        return Err("target element has zero or invalid bounding rectangle".into());
    }
    let pad = padding_px as i64;
    let win_left = window_bounds.x as i64;
    let win_top = window_bounds.y as i64;
    let win_right = win_left + window_bounds.width as i64;
    let win_bottom = win_top + window_bounds.height as i64;

    let el_left = element_bounds.x as i64;
    let el_top = element_bounds.y as i64;
    let el_right = el_left + element_bounds.width as i64;
    let el_bottom = el_top + element_bounds.height as i64;

    // Element itself must intersect the validated target window before padding.
    if el_right <= win_left || el_left >= win_right || el_bottom <= win_top || el_top >= win_bottom
    {
        return Err(format!(
            "target element bounds [{},{},{},{}] lie outside target window [{},{},{},{}]",
            element_bounds.x,
            element_bounds.y,
            element_bounds.width,
            element_bounds.height,
            window_bounds.x,
            window_bounds.y,
            window_bounds.width,
            window_bounds.height
        ));
    }

    let left = (el_left - pad).max(win_left);
    let top = (el_top - pad).max(win_top);
    let right = (el_right + pad).min(win_right);
    let bottom = (el_bottom + pad).min(win_bottom);

    let width = right - left;
    let height = bottom - top;
    if width <= 0 || height <= 0 {
        return Err("clamped element crop has zero dimensions".into());
    }
    let x = i32::try_from(left).map_err(|_| "clamped element crop x out of i32 range")?;
    let y = i32::try_from(top).map_err(|_| "clamped element crop y out of i32 range")?;
    let width = u32::try_from(width).map_err(|_| "clamped element crop width out of u32 range")?;
    let height =
        u32::try_from(height).map_err(|_| "clamped element crop height out of u32 range")?;
    Ok(RectPx {
        x,
        y,
        width,
        height,
    })
}

pub(crate) fn handle_capture_element(
    backend: &dyn GuiBackend,
    args: &Value,
    staging_dir: Option<&Path>,
) -> Result<Value, String> {
    let total_start = Instant::now();
    let backend_req = crate::gpu_capture::parse_capture_backend_request(args)?;
    let (hwnd, expected_pid) = parse_target_hwnd_pid(args, "capture_element")?;
    let (selector, resolved_ref) =
        parse_selector_or_element_ref(backend, args, hwnd, expected_pid, "capture_element")?;

    let padding_px = match args.get("padding_px") {
        None | Some(Value::Null) => 0u32,
        Some(v) => {
            let p = v.as_u64().ok_or("padding_px must be integer")?;
            if p > HARD_CAPTURE_PADDING_PX as u64 {
                return Err(format!(
                    "padding_px must be within 0..={HARD_CAPTURE_PADDING_PX}"
                ));
            }
            p as u32
        }
    };
    let timeout_ms = match args.get("timeout_ms") {
        None | Some(Value::Null) => uia::DEFAULT_TIMEOUT_MS,
        Some(v) => {
            let ms = v.as_u64().ok_or("timeout_ms must be integer")?;
            if !(uia::MIN_TIMEOUT_MS..=uia::HARD_TIMEOUT_MS).contains(&ms) {
                return Err(format!(
                    "timeout_ms must be within {}..={}",
                    uia::MIN_TIMEOUT_MS,
                    uia::HARD_TIMEOUT_MS
                ));
            }
            ms
        }
    };

    let pre_proc_creation = if backend.backend_kind() == "mock_synthetic" {
        None
    } else {
        query_process_creation_time_100ns(expected_pid)
    };

    // Fresh UIA resolution enforces PID match, non-offscreen, non-password/protected,
    // uniqueness (non-ambiguous), stale runtime_id rejection, and fresh physical bounds.
    let resolve_start = Instant::now();
    let state_req = InspectControlStateRequest {
        expected_pid,
        selector,
        timeout_ms,
    };
    let state_res = backend.inspect_control_state(hwnd, &state_req)?;
    let resolve_elapsed_ms = resolve_start.elapsed().as_millis() as u64;

    let clamp_bounds = if backend_req.backend == crate::gpu_capture::CaptureBackendKind::Wgc
        && backend.backend_kind() != "mock_synthetic"
    {
        crate::win32::query_window_dwm_bounds_native(hwnd)
            .unwrap_or_else(|| state_res.window.bounds_px.clone())
    } else {
        state_res.window.bounds_px.clone()
    };
    let crop_rect = clamp_padded_element_crop(
        &clamp_bounds,
        &state_res.element.bounds_px,
        padding_px,
    )?;

    // Recheck target HWND, PID, process creation time (when available), class name,
    // and window bounds immediately before window-only GDI capture.
    verify_capture_target_identity_and_geometry(
        backend,
        hwnd,
        expected_pid,
        pre_proc_creation,
        &state_res.window,
    )?;

    // Build explicit window-only capture request (NEVER desktop fallback).
    let mut cap_args = serde_json::Map::new();
    cap_args.insert("target_type".into(), json!("window"));
    cap_args.insert("hwnd".into(), json!(hwnd));
    cap_args.insert(
        "crop_rect_px".into(),
        json!({
            "x": crop_rect.x,
            "y": crop_rect.y,
            "width": crop_rect.width,
            "height": crop_rect.height,
        }),
    );
    for passthrough in ["format", "jpeg_quality", "jpeg_subsampling", "max_bytes", "capture_backend", "allow_fallback", "capture_timeout_ms", "resize_filter", "previous_frame_sha256", "skip_stage_if_unchanged"] {
        if let Some(v) = args.get(passthrough) {
            cap_args.insert(passthrough.into(), v.clone());
        }
    }

    let mut out = handle_capture(backend, &Value::Object(cap_args), staging_dir)?;
    let total_elapsed_ms = total_start.elapsed().as_millis() as u64;

    if let Some(obj) = out.as_object_mut() {
        obj.insert("capture_mode".into(), json!("window_only_element_crop"));
        obj.insert("window".into(), json!(state_res.window));
        obj.insert("element".into(), json!(state_res.element));
        obj.insert("element_bounds_px".into(), json!(state_res.element.bounds_px));
        obj.insert("crop_rect_px".into(), json!(crop_rect));
        obj.insert("padding_px".into(), json!(padding_px));
        obj.insert("dpi".into(), json!(state_res.window.dpi));
        obj.insert("scale_factor".into(), json!(state_res.window.scale_factor));
        obj.insert("resolve_elapsed_ms".into(), json!(resolve_elapsed_ms));
        obj.insert("total_elapsed_ms".into(), json!(total_elapsed_ms));
        obj.insert("pre_capture_identity_verified".into(), json!(true));
        obj.insert(
            "non_atomic_race_note".into(),
            json!(CAPTURE_NON_ATOMIC_RACE_NOTE),
        );
        if let Some(rr) = resolved_ref {
            obj.insert("resolved_ref".into(), rr);
        }
    }
    Ok(out)
}
#[derive(Debug, Clone)]
enum WaitPredicate {
    ControlPresent,
    ControlAbsent,
    ControlEnabled,
    ControlDisabled,
    ToggleState(String),
    IsSelected(bool),
    ExpandCollapseState(String),
    ValueEquals(String),
    RangeValueEquals { expected: f64, tolerance: f64 },
}

impl WaitPredicate {
    fn kind_name(&self) -> &'static str {
        match self {
            Self::ControlPresent => "control_present",
            Self::ControlAbsent => "control_absent",
            Self::ControlEnabled => "control_enabled",
            Self::ControlDisabled => "control_disabled",
            Self::ToggleState(_) => "toggle_state",
            Self::IsSelected(_) => "is_selected",
            Self::ExpandCollapseState(_) => "expand_collapse_state",
            Self::ValueEquals(_) => "value_equals",
            Self::RangeValueEquals { .. } => "range_value_equals",
        }
    }
}

fn parse_wait_predicate(args: &Value) -> Result<WaitPredicate, String> {
    let raw = args
        .get("predicate")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "wait_for_ui_state requires non-empty string 'predicate'".to_string())?;
    match raw.to_ascii_lowercase().as_str() {
        "control_present" => Ok(WaitPredicate::ControlPresent),
        "control_absent" => Ok(WaitPredicate::ControlAbsent),
        "control_enabled" => Ok(WaitPredicate::ControlEnabled),
        "control_disabled" => Ok(WaitPredicate::ControlDisabled),
        "toggle_state" => {
            let st = args
                .get("expected_state")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .ok_or("predicate 'toggle_state' requires string 'expected_state' ('off'|'on'|'indeterminate')")?;
            if !matches!(st.as_str(), "off" | "on" | "indeterminate") {
                return Err(format!(
                    "invalid toggle_state expected_state '{st}' (expected 'off', 'on', or 'indeterminate')"
                ));
            }
            Ok(WaitPredicate::ToggleState(st))
        }
        "is_selected" => {
            let b = args
                .get("expected_bool")
                .and_then(Value::as_bool)
                .ok_or("predicate 'is_selected' requires boolean 'expected_bool'")?;
            Ok(WaitPredicate::IsSelected(b))
        }
        "expand_collapse_state" => {
            let st = args
                .get("expected_state")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .ok_or("predicate 'expand_collapse_state' requires string 'expected_state'")?;
            if !matches!(
                st.as_str(),
                "collapsed" | "expanded" | "partially_expanded" | "leaf_node"
            ) {
                return Err(format!(
                    "invalid expand_collapse_state expected_state '{st}' (expected 'collapsed', 'expanded', 'partially_expanded', or 'leaf_node')"
                ));
            }
            Ok(WaitPredicate::ExpandCollapseState(st))
        }
        "value_equals" => {
            let v = args
                .get("expected_value")
                .and_then(Value::as_str)
                .ok_or("predicate 'value_equals' requires string 'expected_value'")?;
            Ok(WaitPredicate::ValueEquals(v.to_string()))
        }
        "range_value_equals" => {
            let expected = args
                .get("expected_number")
                .and_then(Value::as_f64)
                .filter(|v| v.is_finite())
                .ok_or("predicate 'range_value_equals' requires finite number 'expected_number'")?;
            let tolerance = match args.get("tolerance") {
                None | Some(Value::Null) => 1e-6_f64,
                Some(v) => v
                    .as_f64()
                    .filter(|t| t.is_finite() && *t >= 0.0)
                    .ok_or("tolerance must be a finite non-negative number")?,
            };
            Ok(WaitPredicate::RangeValueEquals {
                expected,
                tolerance,
            })
        }
        other => Err(format!(
            "unsupported predicate '{other}' (expected one of control_present, control_absent, control_enabled, control_disabled, toggle_state, is_selected, expand_collapse_state, value_equals, range_value_equals)"
        )),
    }
}

fn verify_live_target(
    backend: &dyn GuiBackend,
    hwnd: u64,
    expected_pid: u32,
) -> Result<WindowInfo, String> {
    let windows = backend.list_windows()?;
    let win = windows
        .into_iter()
        .find(|w| w.hwnd == hwnd)
        .ok_or_else(|| format!("target window hwnd {hwnd} no longer exists"))?;
    if win.pid != expected_pid {
        return Err(format!(
            "target window hwnd {hwnd} pid changed: expected {expected_pid}, actual {}",
            win.pid
        ));
    }
    Ok(win)
}

pub(crate) fn verify_capture_target_identity_and_geometry(
    backend: &dyn GuiBackend,
    hwnd: u64,
    expected_pid: u32,
    pre_proc_creation: Option<u64>,
    resolved_window: &WindowInfo,
) -> Result<WindowInfo, String> {
    let live_win = verify_live_target(backend, hwnd, expected_pid)?;
    if !resolved_window.class_name.is_empty() && live_win.class_name != resolved_window.class_name {
        return Err(format!(
            "target window hwnd {hwnd} class changed before capture (possible HWND reuse): expected '{}', actual '{}'",
            resolved_window.class_name, live_win.class_name
        ));
    }
    if live_win.bounds_px != resolved_window.bounds_px {
        return Err(format!(
            "target window hwnd {hwnd} bounds changed before capture: resolved [{},{},{},{}], live [{},{},{},{}]",
            resolved_window.bounds_px.x,
            resolved_window.bounds_px.y,
            resolved_window.bounds_px.width,
            resolved_window.bounds_px.height,
            live_win.bounds_px.x,
            live_win.bounds_px.y,
            live_win.bounds_px.width,
            live_win.bounds_px.height
        ));
    }
    if let Some(t0) = pre_proc_creation {
        match query_process_creation_time_100ns(expected_pid) {
            Some(t1) if t1 == t0 => {}
            Some(t1) => {
                return Err(format!(
                    "target pid {expected_pid} creation time changed before capture (possible PID reuse): expected {t0}, actual {t1}"
                ));
            }
            None => {
                return Err(format!(
                    "target pid {expected_pid} creation time unavailable before capture (process may have exited)"
                ));
            }
        }
    }
    Ok(live_win)
}

fn selector_matches_node_exact(node: &UiTextNode, sel: &UiaControlSelector) -> bool {
    if !node.role.eq_ignore_ascii_case(&sel.role) {
        return false;
    }
    if let Some(ref name) = sel.name {
        if node.name.trim() != name.trim() {
            return false;
        }
    }
    if let Some(ref aid) = sel.automation_id {
        if node.automation_id.as_deref() != Some(aid.as_str()) {
            return false;
        }
    }
    if let Some(ref bounds) = sel.expected_bounds_px {
        if &node.bounds_px != bounds {
            return false;
        }
    }
    if let Some(ref rt) = sel.expected_runtime_id {
        if node.runtime_id.as_deref() != Some(rt.as_slice()) {
            return false;
        }
    }
    true
}

fn is_fail_closed_security_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("password") || lower.contains("outside single_window scope")
}

#[allow(clippy::too_many_arguments)]
fn build_wait_response(
    backend_kind: &str,
    status: &str,
    matched: bool,
    predicate: &str,
    attempts: usize,
    elapsed_ms: u64,
    timeout_ms: u64,
    skipped_due_to_insufficient_budget: bool,
    window: Option<WindowInfo>,
    observed_state: Option<Value>,
    reason: Option<String>,
    resolved_ref: Option<Value>,
) -> Value {
    let overshoot_ms = elapsed_ms.saturating_sub(timeout_ms);
    let mut out = json!({
        "backend": backend_kind,
        "coordinate_space": "physical_pixels",
        "status": status,
        "matched": matched,
        "predicate": predicate,
        "attempts": attempts,
        "elapsed_ms": elapsed_ms,
        "timeout_ms": timeout_ms,
        "overshoot_ms": overshoot_ms,
        "skipped_due_to_insufficient_budget": skipped_due_to_insufficient_budget,
        "deadline_semantics": "best_effort_between_attempts",
        "blocking_caveat": WAIT_BLOCKING_CAVEAT,
    });
    if let Some(obj) = out.as_object_mut() {
        if let Some(w) = window {
            obj.insert("window".into(), json!(w));
        }
        if let Some(obs) = observed_state {
            obj.insert("observed_state".into(), obs);
        }
        if let Some(r) = reason {
            obj.insert("reason".into(), json!(r));
        }
        if let Some(rr) = resolved_ref {
            obj.insert("resolved_ref".into(), rr);
        }
    }
    out
}
pub(crate) fn handle_wait_for_ui_state(
    backend: &dyn GuiBackend,
    args: &Value,
) -> Result<Value, String> {
    let (hwnd, expected_pid) = parse_target_hwnd_pid(args, "wait_for_ui_state")?;
    let predicate = parse_wait_predicate(args)?;
    let (selector, resolved_ref) =
        parse_selector_or_element_ref(backend, args, hwnd, expected_pid, "wait_for_ui_state")?;
    let root_selector = parse_optional_root_selector(args)?;

    let timeout_ms = match args.get("timeout_ms") {
        None | Some(Value::Null) => DEFAULT_WAIT_TIMEOUT_MS,
        Some(v) => {
            let ms = v.as_u64().ok_or("timeout_ms must be integer")?;
            if !(MIN_WAIT_TIMEOUT_MS..=HARD_WAIT_TIMEOUT_MS).contains(&ms) {
                return Err(format!(
                    "timeout_ms must be within {MIN_WAIT_TIMEOUT_MS}..={HARD_WAIT_TIMEOUT_MS}"
                ));
            }
            ms
        }
    };
    let interval_ms = match args.get("interval_ms") {
        None | Some(Value::Null) => DEFAULT_WAIT_INTERVAL_MS,
        Some(v) => {
            let ms = v.as_u64().ok_or("interval_ms must be integer")?;
            if !(MIN_WAIT_INTERVAL_MS..=HARD_WAIT_INTERVAL_MS).contains(&ms) {
                return Err(format!(
                    "interval_ms must be within {MIN_WAIT_INTERVAL_MS}..={HARD_WAIT_INTERVAL_MS}"
                ));
            }
            ms
        }
    };
    let max_attempts = match args.get("max_attempts") {
        None | Some(Value::Null) => DEFAULT_WAIT_MAX_ATTEMPTS,
        Some(v) => {
            let n = v.as_u64().ok_or("max_attempts must be integer")? as usize;
            if n == 0 || n > HARD_WAIT_MAX_ATTEMPTS {
                return Err(format!(
                    "max_attempts must be within 1..={HARD_WAIT_MAX_ATTEMPTS}"
                ));
            }
            n
        }
    };
    let per_attempt_timeout_ms = match args.get("per_attempt_timeout_ms") {
        None | Some(Value::Null) => DEFAULT_WAIT_PER_ATTEMPT_TIMEOUT_MS,
        Some(v) => {
            let ms = v.as_u64().ok_or("per_attempt_timeout_ms must be integer")?;
            if !(MIN_WAIT_PER_ATTEMPT_TIMEOUT_MS..=HARD_WAIT_PER_ATTEMPT_TIMEOUT_MS).contains(&ms) {
                return Err(format!(
                    "per_attempt_timeout_ms must be within {MIN_WAIT_PER_ATTEMPT_TIMEOUT_MS}..={HARD_WAIT_PER_ATTEMPT_TIMEOUT_MS}"
                ));
            }
            ms
        }
    };
    let use_cache = match args.get("use_cache") {
        None | Some(Value::Null) => false,
        Some(v) => v.as_bool().ok_or("use_cache must be boolean")?,
    };

    let start = Instant::now();
    let deadline = start + Duration::from_millis(timeout_ms);
    let mut attempts: usize = 0;
    let mut last_window: Option<WindowInfo> = None;
    let mut last_observed: Option<Value> = None;
    let mut last_incomplete = false;
    let mut last_read_error: Option<String> = None;
    let mut saw_clean_non_match = false;
    let mut skipped_due_to_insufficient_budget = false;

    while attempts < max_attempts {
        let now = Instant::now();
        if attempts > 0 {
            let rem_ms = deadline.saturating_duration_since(now).as_millis() as u64;
            if rem_ms < MIN_NEW_ATTEMPT_BUDGET_MS {
                skipped_due_to_insufficient_budget = true;
                break;
            }
        }
        attempts += 1;

        let win = match verify_live_target(backend, hwnd, expected_pid) {
            Ok(w) => w,
            Err(reason) => {
                return Ok(build_wait_response(
                    backend.backend_kind(),
                    "target_invalid",
                    false,
                    predicate.kind_name(),
                    attempts,
                    start.elapsed().as_millis() as u64,
                    timeout_ms,
                    skipped_due_to_insufficient_budget,
                    last_window,
                    last_observed,
                    Some(reason),
                    resolved_ref,
                ));
            }
        };
        last_window = Some(win);

        let remaining_ms = deadline
            .saturating_duration_since(Instant::now())
            .as_millis() as u64;
        let attempt_timeout_ms = per_attempt_timeout_ms
            .min(remaining_ms.max(uia::MIN_TIMEOUT_MS))
            .max(uia::MIN_TIMEOUT_MS);

        match &predicate {
            WaitPredicate::ControlPresent | WaitPredicate::ControlAbsent => {
                let opts = InspectWindowOptions {
                    expected_pid: Some(expected_pid),
                    max_nodes: uia::HARD_MAX_NODES,
                    max_text_chars: uia::DEFAULT_MAX_TEXT_CHARS,
                    max_total_chars: uia::HARD_MAX_TOTAL_CHARS,
                    timeout_ms: attempt_timeout_ms,
                    include_offscreen: false,
                    include_control_states: false,
                    include_refs: true,
                    interactive_only: false,
                    roles: vec![selector.role.clone()],
                    name_contains: selector.name.clone(),
                    automation_id: selector.automation_id.clone(),
                    root_selector: root_selector.clone(),
                    use_cache,
                };
                match backend.inspect_window_text(hwnd, &opts) {
                    Ok(insp) => {
                        let incomplete = insp.stats.truncated || insp.stats.timed_out;
                        let matches: Vec<&UiTextNode> = insp
                            .nodes
                            .iter()
                            .filter(|n| selector_matches_node_exact(n, &selector))
                            .collect();
                        last_observed = Some(json!({
                            "match_count": matches.len(),
                            "complete": insp.stats.complete,
                            "truncated": insp.stats.truncated,
                            "timed_out": insp.stats.timed_out,
                        }));
                        if incomplete {
                            last_incomplete = true;
                            last_read_error = None;
                        } else {
                            last_incomplete = false;
                            last_read_error = None;
                            let matched = match predicate {
                                WaitPredicate::ControlPresent => matches.len() == 1,
                                WaitPredicate::ControlAbsent => matches.is_empty(),
                                _ => unreachable!(),
                            };
                            if matched {
                                if let Some(el) = matches.first() {
                                    last_observed = Some(compact_node_json(el, None));
                                }
                                return Ok(build_wait_response(
                                    backend.backend_kind(),
                                    "matched",
                                    true,
                                    predicate.kind_name(),
                                    attempts,
                                    start.elapsed().as_millis() as u64,
                                    timeout_ms,
                                    skipped_due_to_insufficient_budget,
                                    last_window,
                                    last_observed,
                                    None,
                                    resolved_ref,
                                ));
                            }
                            saw_clean_non_match = true;
                        }
                    }
                    Err(err) => {
                        last_incomplete = false;
                        last_read_error = Some(err.clone());
                        if is_fail_closed_security_error(&err) {
                            return Ok(build_wait_response(
                                backend.backend_kind(),
                                "read_error",
                                false,
                                predicate.kind_name(),
                                attempts,
                                start.elapsed().as_millis() as u64,
                                timeout_ms,
                                skipped_due_to_insufficient_budget,
                                last_window,
                                last_observed,
                                Some(err),
                                resolved_ref,
                            ));
                        }
                    }
                }
            }
            WaitPredicate::ValueEquals(expected_val) => {
                let mut h = Sha256::new();
                h.update(expected_val.as_bytes());
                let expected_sha256 = format!("{:x}", h.finalize());
                let req = VerifyControlValueRequest {
                    expected_pid,
                    selector: selector.clone(),
                    expected_value: Some(expected_val.clone()),
                    expected_sha256,
                    expected_utf8_bytes: Some(expected_val.len()),
                    timeout_ms: attempt_timeout_ms,
                };
                match backend.verify_control_value(hwnd, &req) {
                    Ok(res) => {
                        last_observed = Some(json!({
                            "exact_match": res.exact_match,
                            "truncated": res.truncated,
                            "actual_utf8_bytes": res.actual_utf8_bytes,
                            "actual_sha256": res.actual_sha256,
                        }));
                        if res.truncated {
                            last_incomplete = true;
                            last_read_error = None;
                        } else if res.exact_match {
                            return Ok(build_wait_response(
                                backend.backend_kind(),
                                "matched",
                                true,
                                predicate.kind_name(),
                                attempts,
                                start.elapsed().as_millis() as u64,
                                timeout_ms,
                                skipped_due_to_insufficient_budget,
                                last_window,
                                last_observed,
                                None,
                                resolved_ref,
                            ));
                        } else {
                            last_incomplete = false;
                            last_read_error = None;
                            saw_clean_non_match = true;
                        }
                    }
                    Err(err) => {
                        last_incomplete = false;
                        last_read_error = Some(err.clone());
                        if is_fail_closed_security_error(&err) {
                            return Ok(build_wait_response(
                                backend.backend_kind(),
                                "read_error",
                                false,
                                predicate.kind_name(),
                                attempts,
                                start.elapsed().as_millis() as u64,
                                timeout_ms,
                                skipped_due_to_insufficient_budget,
                                last_window,
                                last_observed,
                                Some(err),
                                resolved_ref,
                            ));
                        }
                    }
                }
            }
            _ => {
                let req = InspectControlStateRequest {
                    expected_pid,
                    selector: selector.clone(),
                    timeout_ms: attempt_timeout_ms,
                };
                match backend.inspect_control_state(hwnd, &req) {
                    Ok(res) => {
                        let matched = match &predicate {
                            WaitPredicate::ControlEnabled => res.element.enabled,
                            WaitPredicate::ControlDisabled => !res.element.enabled,
                            WaitPredicate::ToggleState(exp) => res
                                .patterns
                                .toggle
                                .state
                                .as_deref()
                                .is_some_and(|s| s.eq_ignore_ascii_case(exp)),
                            WaitPredicate::IsSelected(exp) => {
                                res.patterns.selection_item.is_selected == Some(*exp)
                            }
                            WaitPredicate::ExpandCollapseState(exp) => res
                                .patterns
                                .expand_collapse
                                .state
                                .as_deref()
                                .is_some_and(|s| s.eq_ignore_ascii_case(exp)),
                            WaitPredicate::RangeValueEquals {
                                expected,
                                tolerance,
                            } => res
                                .patterns
                                .range_value
                                .value
                                .is_some_and(|v| (v - *expected).abs() <= *tolerance),
                            _ => unreachable!(),
                        };
                        last_observed = Some(json!({
                            "element": res.element,
                            "patterns": res.patterns,
                        }));
                        last_incomplete = false;
                        last_read_error = None;
                        if matched {
                            return Ok(build_wait_response(
                                backend.backend_kind(),
                                "matched",
                                true,
                                predicate.kind_name(),
                                attempts,
                                start.elapsed().as_millis() as u64,
                                timeout_ms,
                                skipped_due_to_insufficient_budget,
                                last_window,
                                last_observed,
                                None,
                                resolved_ref,
                            ));
                        }
                        saw_clean_non_match = true;
                    }
                    Err(err) => {
                        last_incomplete = false;
                        last_read_error = Some(err.clone());
                        if is_fail_closed_security_error(&err) {
                            return Ok(build_wait_response(
                                backend.backend_kind(),
                                "read_error",
                                false,
                                predicate.kind_name(),
                                attempts,
                                start.elapsed().as_millis() as u64,
                                timeout_ms,
                                skipped_due_to_insufficient_budget,
                                last_window,
                                last_observed,
                                Some(err),
                                resolved_ref,
                            ));
                        }
                    }
                }
            }
        }

        if attempts >= max_attempts {
            break;
        }
        let now_after = Instant::now();
        let rem_after_ms = deadline.saturating_duration_since(now_after).as_millis() as u64;
        if rem_after_ms < MIN_NEW_ATTEMPT_BUDGET_MS {
            skipped_due_to_insufficient_budget = true;
            break;
        }
        let max_sleep = rem_after_ms.saturating_sub(MIN_NEW_ATTEMPT_BUDGET_MS);
        let sleep_ms = interval_ms.min(max_sleep);
        if sleep_ms > 0 {
            thread::sleep(Duration::from_millis(sleep_ms));
        }
    }

    let (status, reason) = if last_incomplete {
        (
            "incomplete",
            Some("latest UIA read was truncated or timed out; state not proven".to_string()),
        )
    } else if let Some(err) = last_read_error {
        if !saw_clean_non_match {
            ("read_error", Some(err))
        } else {
            ("timeout", Some(format!("deadline reached; last error: {err}")))
        }
    } else {
        (
            "timeout",
            Some("predicate not satisfied within timeout/max_attempts".to_string()),
        )
    };

    Ok(build_wait_response(
        backend.backend_kind(),
        status,
        false,
        predicate.kind_name(),
        attempts,
        start.elapsed().as_millis() as u64,
        timeout_ms,
        skipped_due_to_insufficient_budget,
        last_window,
        last_observed,
        reason,
        resolved_ref,
    ))
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::RawRgbImage;
    use crate::handle_op;
    use crate::uia::{
        ControlPatternStates, ControlStateInspection, ControlValuePatternStatus,
        ControlValueVerification, ExpandCollapsePatternState, InspectWindowStats,
        RangeValuePatternState, SelectionItemPatternState, TogglePatternState,
        UiaResolutionDiagnostics, VerifiedControlElement, WindowTextInspection,
    };
    use crate::win32::{CapturedFrame, DisplayInfo};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    struct ScriptedStep50cBackend {
        windows: Mutex<Vec<WindowInfo>>,
        nodes: Mutex<Vec<UiTextNode>>,
        truncated: Mutex<bool>,
        control_enabled_after: usize,
        inspect_calls: AtomicUsize,
        lose_window_after: Option<usize>,
        list_calls: AtomicUsize,
        fail_state_with: Mutex<Option<String>>,
        mutate_bounds_after_list: Option<usize>,
        mutate_class_after_list: Option<usize>,
        inspect_delay_ms: u64,
    }

    impl ScriptedStep50cBackend {
        fn new() -> Self {
            let win = WindowInfo {
                hwnd: 0x50C1,
                title: "Step50C App".into(),
                class_name: "Step50CWin".into(),
                pid: 4242,
                bounds_px: RectPx {
                    x: -1920,
                    y: -200,
                    width: 800,
                    height: 600,
                },
                dpi: 144,
                scale_factor: 1.5,
                display_id: Some("DISPLAY2".into()),
                is_minimized: false,
                is_visible: true,
            };
            let nodes = vec![
                UiTextNode {
                    ref_id: None,
                    role: "Button".into(),
                    name: "Submit".into(),
                    value: None,
                    bounds_px: RectPx {
                        x: -1820,
                        y: -100,
                        width: 120,
                        height: 40,
                    },
                    enabled: true,
                    focused: false,
                    toggle_state: None,
                    is_selected: None,
                    expand_collapse_state: None,
                    range_value: None,
                    automation_id: Some("btn_submit".into()),
                    runtime_id: Some(vec![42, 1001]),
                },
                UiTextNode {
                    ref_id: None,
                    role: "Button".into(),
                    name: "Dup".into(),
                    value: None,
                    bounds_px: RectPx {
                        x: -1600,
                        y: -100,
                        width: 80,
                        height: 30,
                    },
                    enabled: true,
                    focused: false,
                    toggle_state: None,
                    is_selected: None,
                    expand_collapse_state: None,
                    range_value: None,
                    automation_id: None,
                    runtime_id: Some(vec![42, 1002]),
                },
                UiTextNode {
                    ref_id: None,
                    role: "Button".into(),
                    name: "Dup".into(),
                    value: None,
                    bounds_px: RectPx {
                        x: -1500,
                        y: -100,
                        width: 80,
                        height: 30,
                    },
                    enabled: true,
                    focused: false,
                    toggle_state: None,
                    is_selected: None,
                    expand_collapse_state: None,
                    range_value: None,
                    automation_id: None,
                    runtime_id: Some(vec![42, 1003]),
                },
            ];
            Self {
                windows: Mutex::new(vec![win]),
                nodes: Mutex::new(nodes),
                truncated: Mutex::new(false),
                control_enabled_after: 1,
                inspect_calls: AtomicUsize::new(0),
                lose_window_after: None,
                list_calls: AtomicUsize::new(0),
                fail_state_with: Mutex::new(None),
                mutate_bounds_after_list: None,
                mutate_class_after_list: None,
                inspect_delay_ms: 0,
            }
        }
    }

    impl GuiBackend for ScriptedStep50cBackend {
        fn backend_kind(&self) -> &'static str {
            "mock_synthetic"
        }

        fn list_displays(&self) -> Result<Vec<DisplayInfo>, String> {
            Ok(vec![])
        }

        fn list_windows(&self) -> Result<Vec<WindowInfo>, String> {
            let n = self.list_calls.fetch_add(1, Ordering::SeqCst) + 1;
            if let Some(after) = self.lose_window_after {
                if n > after {
                    return Ok(vec![]);
                }
            }
            let mut wins = self.windows.lock().unwrap().clone();
            if let Some(after) = self.mutate_bounds_after_list {
                if n > after {
                    for w in &mut wins { w.bounds_px.x += 50; }
                }
            }
            if let Some(after) = self.mutate_class_after_list {
                if n > after {
                    for w in &mut wins { w.class_name = "ReusedHwndClass".into(); }
                }
            }
            Ok(wins)
        }

        fn capture_display(&self, _display_id: &str) -> Result<CapturedFrame, String> {
            Err("desktop/display capture must not be called by capture_element".into())
        }

        fn capture_desktop(&self) -> Result<CapturedFrame, String> {
            Err("desktop capture must not be called by capture_element".into())
        }

        fn capture_window(&self, hwnd: u64) -> Result<CapturedFrame, String> {
            let win = self
                .windows
                .lock()
                .unwrap()
                .iter()
                .find(|w| w.hwnd == hwnd)
                .cloned()
                .ok_or_else(|| format!("window hwnd {hwnd} not found"))?;
            let w = win.bounds_px.width;
            let h = win.bounds_px.height;
            Ok(CapturedFrame {
                image: RawRgbImage {
                    width: w,
                    height: h,
                    rgb: vec![0x42; (w as usize) * (h as usize) * 3],
                },
                target_bounds_px: win.bounds_px,
                dpi_x: win.dpi,
                dpi_y: win.dpi,
                scale_factor: win.scale_factor,
                display_id: win.display_id,
                hwnd: Some(win.hwnd),
                window_geometry: None,
            })
        }

        fn inspect_window_text(
            &self,
            hwnd: u64,
            opts: &InspectWindowOptions,
        ) -> Result<WindowTextInspection, String> {
            let win = self
                .windows
                .lock()
                .unwrap()
                .iter()
                .find(|w| w.hwnd == hwnd)
                .cloned()
                .ok_or_else(|| format!("window hwnd {hwnd} not found"))?;
            if let Some(exp) = opts.expected_pid {
                if win.pid != exp {
                    return Err(format!("pid mismatch: expected {exp}, actual {}", win.pid));
                }
            }
            let trunc = *self.truncated.lock().unwrap();
            let nodes: Vec<UiTextNode> = self
                .nodes
                .lock()
                .unwrap()
                .iter()
                .filter(|n| opts.role_matches(&n.role))
                .filter(|n| {
                    opts.automation_id
                        .as_deref()
                        .is_none_or(|aid| n.automation_id.as_deref() == Some(aid))
                })
                .filter(|n| {
                    opts.name_contains.as_deref().is_none_or(|needle| {
                        n.name
                            .to_ascii_lowercase()
                            .contains(&needle.to_ascii_lowercase())
                    })
                })
                .cloned()
                .collect();
            let stats = InspectWindowStats {
                total_descendants: nodes.len(),
                returned_nodes: nodes.len(),
                total_text_chars: 10,
                redacted_password_nodes: 0,
                truncated: trunc,
                timed_out: false,
                filtered: opts.has_filters(),
                complete: !trunc,
                scoped_root: opts.root_selector.as_ref().map(|r| r.role.clone()),
                elapsed_ms: 2,
                phase_timings_ms: None,
                cache_mode: if opts.use_cache {
                    Some("request_local_cache".into())
                } else {
                    Some("direct".into())
                },
                cache_fallback_reason: None,
                cache_properties_count: None,
            };
            Ok(WindowTextInspection {
                window: win,
                stats,
                nodes,
            })
        }

        fn verify_control_value(
            &self,
            hwnd: u64,
            req: &VerifyControlValueRequest,
        ) -> Result<ControlValueVerification, String> {
            if let Some(ref err) = *self.fail_state_with.lock().unwrap() {
                return Err(err.clone());
            }
            let win = self
                .windows
                .lock()
                .unwrap()
                .iter()
                .find(|w| w.hwnd == hwnd)
                .cloned()
                .ok_or_else(|| format!("window hwnd {hwnd} not found"))?;
            let actual = "ready";
            let mut h = Sha256::new();
            h.update(actual.as_bytes());
            let actual_sha = format!("{:x}", h.finalize());
            let exact = actual_sha == req.expected_sha256;
            Ok(ControlValueVerification {
                window: win,
                element: VerifiedControlElement {
                    role: req.selector.role.clone(),
                    name: req.selector.name.clone().unwrap_or_default(),
                    automation_id: req.selector.automation_id.clone().unwrap_or_default(),
                    bounds_px: RectPx {
                        x: -1820,
                        y: -100,
                        width: 120,
                        height: 40,
                    },
                    enabled: true,
                    focused: false,
                },
                exact_match: exact,
                normalized_lf_match: Some(exact),
                truncated: *self.truncated.lock().unwrap(),
                actual_utf8_bytes: Some(actual.len()),
                actual_utf16_units: Some(actual.len()),
                actual_utf8_bytes_lower_bound: Some(actual.len()),
                expected_utf8_bytes: req.expected_utf8_bytes,
                max_utf8_bytes: 65536,
                actual_sha256: Some(actual_sha),
                expected_sha256: req.expected_sha256.clone(),
                value_source: "mock".into(),
                pattern_status: ControlValuePatternStatus::default(),
                diagnostics: UiaResolutionDiagnostics::default(),
                elapsed_ms: 1,
            })
        }

        fn inspect_control_state(
            &self,
            hwnd: u64,
            req: &InspectControlStateRequest,
        ) -> Result<ControlStateInspection, String> {
            if let Some(ref err) = *self.fail_state_with.lock().unwrap() {
                return Err(err.clone());
            }
            let win = self
                .windows
                .lock()
                .unwrap()
                .iter()
                .find(|w| w.hwnd == hwnd)
                .cloned()
                .ok_or_else(|| format!("window hwnd {hwnd} not found"))?;
            if self.inspect_delay_ms > 0 {
                std::thread::sleep(std::time::Duration::from_millis(self.inspect_delay_ms));
            }
            let call_n = self.inspect_calls.fetch_add(1, Ordering::SeqCst) + 1;
            let matches: Vec<UiTextNode> = self
                .nodes
                .lock()
                .unwrap()
                .iter()
                .filter(|n| selector_matches_node_exact(n, &req.selector))
                .cloned()
                .collect();
            if matches.is_empty() {
                return Err("control not found".into());
            }
            if matches.len() > 1 {
                return Err("ambiguous selector matched multiple controls".into());
            }
            let node = &matches[0];
            Ok(ControlStateInspection {
                window: win,
                element: VerifiedControlElement {
                    role: node.role.clone(),
                    name: node.name.clone(),
                    automation_id: node.automation_id.clone().unwrap_or_default(),
                    bounds_px: node.bounds_px.clone(),
                    enabled: call_n >= self.control_enabled_after,
                    focused: node.focused,
                },
                patterns: ControlPatternStates {
                    toggle: TogglePatternState {
                        supported: true,
                        state: Some("on".into()),
                        pattern_hr: None,
                        state_hr: None,
                    },
                    selection_item: SelectionItemPatternState {
                        supported: true,
                        is_selected: Some(true),
                        pattern_hr: None,
                        state_hr: None,
                    },
                    expand_collapse: ExpandCollapsePatternState {
                        supported: true,
                        state: Some("expanded".into()),
                        pattern_hr: None,
                        state_hr: None,
                    },
                    range_value: RangeValuePatternState {
                        supported: true,
                        value: Some(50.0),
                        minimum: Some(0.0),
                        maximum: Some(100.0),
                        small_change: Some(1.0),
                        large_change: Some(10.0),
                        is_read_only: Some(false),
                        pattern_hr: None,
                        state_hr: None,
                    },
                    ..ControlPatternStates::default()
                },
                diagnostics: UiaResolutionDiagnostics::default(),
                elapsed_ms: 1,
            })
        }
    }
    #[test]
    fn find_element_unique_ambiguous_not_found_incomplete_and_ref_roundtrip() {
        let _env_guard = crate::tests::SNAPSHOT_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let snap_dir = std::env::temp_dir().join(format!("smh-step50c-snap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&snap_dir);
        std::env::set_var("SMH_UIA_SNAPSHOT_DIR", &snap_dir);
        let backend = ScriptedStep50cBackend::new();

        // Unique with include_ref + root scope + use_cache
        let res = handle_op(
            &backend,
            "find_element",
            &json!({
                "hwnd": 0x50C1,
                "expected_pid": 4242,
                "selector": { "role": "Button", "name": "Submit" },
                "root_role": "Pane",
                "use_cache": true,
                "include_ref": true
            }),
            None,
        )
        .expect("unique find_element should succeed");
        assert_eq!(res["status"], "unique");
        assert_eq!(res["found"], true);
        assert_eq!(res["element"]["ref"], "e1");
        assert_eq!(res["element"]["automation_id"], "btn_submit");
        assert_eq!(res["cache_mode"], "request_local_cache");
        assert_eq!(res["scoped_root"], "Pane");
        let snap_id = res["snapshot_id"].as_str().unwrap().to_string();
        assert!(snap_id.starts_with("snap_"));

        // Capture element using the snapshot ref issued by find_element
        let tmp_dir = std::env::temp_dir().join(format!("smh-step50c-cap-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let cap = handle_op(
            &backend,
            "capture_element",
            &json!({
                "hwnd": 0x50C1,
                "expected_pid": 4242,
                "element_ref": { "snapshot_id": snap_id, "ref": "e1" },
                "padding_px": 10,
                "format": "png"
            }),
            Some(&tmp_dir),
        )
        .expect("capture_element via ref should succeed");
        assert_eq!(cap["capture_mode"], "window_only_element_crop");
        assert_eq!(cap["encoded_width_px"], 140); // 120 + 2*10
        assert_eq!(cap["encoded_height_px"], 60); // 40 + 2*10
        assert_eq!(cap["dpi"], 144);
        assert_eq!(cap["resolved_ref"]["ref"], "e1");
        let _ = std::fs::remove_dir_all(&tmp_dir);

        // Ambiguous
        let amb = handle_op(
            &backend,
            "find_element",
            &json!({
                "hwnd": 0x50C1,
                "expected_pid": 4242,
                "selector": { "role": "Button", "name": "Dup" },
                "max_candidates": 2
            }),
            None,
        )
        .unwrap();
        assert_eq!(amb["status"], "ambiguous");
        assert_eq!(amb["found"], false);
        assert_eq!(amb["match_count"], 2);
        assert_eq!(amb["candidates"].as_array().unwrap().len(), 2);

        // Not found
        let nf = handle_op(
            &backend,
            "find_element",
            &json!({
                "hwnd": 0x50C1,
                "expected_pid": 4242,
                "selector": { "role": "Button", "name": "Missing" }
            }),
            None,
        )
        .unwrap();
        assert_eq!(nf["status"], "not_found");
        assert_eq!(nf["found"], false);

        // Truncated/incomplete never claims unique or issues ref
        *backend.truncated.lock().unwrap() = true;
        let inc = handle_op(
            &backend,
            "find_element",
            &json!({
                "hwnd": 0x50C1,
                "expected_pid": 4242,
                "selector": { "role": "Button", "name": "Submit" },
                "include_ref": true
            }),
            None,
        )
        .unwrap();
        assert_eq!(inc["status"], "incomplete");
        assert_eq!(inc["found"], false);
        assert!(inc.get("snapshot_id").is_none());

        // Empty selector rejected
        assert!(handle_op(
            &backend,
            "find_element",
            &json!({ "hwnd": 0x50C1, "expected_pid": 4242, "selector": {} }),
            None,
        )
        .is_err());
        std::env::remove_var("SMH_UIA_SNAPSHOT_DIR");
        let _ = std::fs::remove_dir_all(&snap_dir);
    }

    #[test]
    fn capture_element_clamping_negative_origin_and_fail_closed_cases() {
        let win = RectPx {
            x: -1920,
            y: -200,
            width: 800,
            height: 600,
        };
        // Element near negative top-left corner: padding must clamp to window origin
        let el = RectPx {
            x: -1915,
            y: -195,
            width: 50,
            height: 30,
        };
        let cropped = clamp_padded_element_crop(&win, &el, 20).unwrap();
        assert_eq!(
            cropped,
            RectPx {
                x: -1920,
                y: -200,
                width: 75,
                height: 55
            }
        );

        // Zero-bounds rejected
        assert!(clamp_padded_element_crop(
            &win,
            &RectPx {
                x: -1800,
                y: -100,
                width: 0,
                height: 20
            },
            0
        )
        .is_err());

        // Outside window rejected (no desktop fallback)
        assert!(clamp_padded_element_crop(
            &win,
            &RectPx {
                x: 100,
                y: 100,
                width: 50,
                height: 20
            },
            0
        )
        .is_err());

        // Password / protected failure bubbles fail-closed
        let backend = ScriptedStep50cBackend::new();
        *backend.fail_state_with.lock().unwrap() =
            Some("password control is protected and cannot be inspected".into());
        assert!(handle_op(
            &backend,
            "capture_element",
            &json!({
                "hwnd": 0x50C1,
                "expected_pid": 4242,
                "selector": { "role": "Button", "name": "Submit" }
            }),
            None,
        )
        .is_err());

        // Stale/unknown snapshot ref rejected
        *backend.fail_state_with.lock().unwrap() = None;
        assert!(handle_op(
            &backend,
            "capture_element",
            &json!({
                "hwnd": 0x50C1,
                "expected_pid": 4242,
                "element_ref": { "snapshot_id": "snap_9999999999_1_1", "ref": "e1" }
            }),
            None,
        )
        .is_err());
    }

    #[test]
    fn wait_for_ui_state_transitions_truncation_target_loss_and_caps() {
        // Multi-attempt transition: disabled on attempts 1..2, enabled on attempt 3
        let mut backend = ScriptedStep50cBackend::new();
        backend.control_enabled_after = 3;
        let res = handle_op(
            &backend,
            "wait_for_ui_state",
            &json!({
                "hwnd": 0x50C1,
                "expected_pid": 4242,
                "predicate": "control_enabled",
                "selector": { "role": "Button", "name": "Submit" },
                "timeout_ms": 2000,
                "interval_ms": 50,
                "max_attempts": 5
            }),
            None,
        )
        .unwrap();
        assert_eq!(res["status"], "matched");
        assert_eq!(res["matched"], true);
        assert_eq!(res["attempts"], 3);

        // Immediate pattern & value predicates
        for (pred, extra) in [
            ("toggle_state", json!({ "expected_state": "on" })),
            ("is_selected", json!({ "expected_bool": true })),
            ("expand_collapse_state", json!({ "expected_state": "expanded" })),
            ("range_value_equals", json!({ "expected_number": 50.0 })),
            ("value_equals", json!({ "expected_value": "ready" })),
            ("control_present", json!({})),
        ] {
            let mut body = json!({
                "hwnd": 0x50C1,
                "expected_pid": 4242,
                "predicate": pred,
                "selector": { "role": "Button", "name": "Submit" },
                "timeout_ms": 500,
                "interval_ms": 50,
                "max_attempts": 2
            });
            if let Some(m) = extra.as_object() {
                for (k, v) in m {
                    body[k] = v.clone();
                }
            }
            let r = handle_op(&backend, "wait_for_ui_state", &body, None).unwrap();
            assert_eq!(r["status"], "matched", "predicate {pred} should match");
            assert_eq!(r["matched"], true);
        }

        // control_absent MUST NEVER infer absence from a truncated read
        let trunc_backend = ScriptedStep50cBackend::new();
        *trunc_backend.truncated.lock().unwrap() = true;
        let inc = handle_op(
            &trunc_backend,
            "wait_for_ui_state",
            &json!({
                "hwnd": 0x50C1,
                "expected_pid": 4242,
                "predicate": "control_absent",
                "selector": { "role": "Button", "name": "Missing" },
                "timeout_ms": 500,
                "interval_ms": 50,
                "max_attempts": 2
            }),
            None,
        )
        .unwrap();
        assert_eq!(inc["status"], "incomplete");
        assert_eq!(inc["matched"], false);

        // Clean complete read with 0 matches satisfies control_absent
        *trunc_backend.truncated.lock().unwrap() = false;
        let abs = handle_op(
            &trunc_backend,
            "wait_for_ui_state",
            &json!({
                "hwnd": 0x50C1,
                "expected_pid": 4242,
                "predicate": "control_absent",
                "selector": { "role": "Button", "name": "Missing" },
                "timeout_ms": 500,
                "interval_ms": 50,
                "max_attempts": 2
            }),
            None,
        )
        .unwrap();
        assert_eq!(abs["status"], "matched");
        assert_eq!(abs["matched"], true);

        // Target lost mid-wait returns target_invalid
        let mut lost_backend = ScriptedStep50cBackend::new();
        lost_backend.control_enabled_after = 99;
        lost_backend.lose_window_after = Some(1);
        let lost = handle_op(
            &lost_backend,
            "wait_for_ui_state",
            &json!({
                "hwnd": 0x50C1,
                "expected_pid": 4242,
                "predicate": "control_enabled",
                "selector": { "role": "Button", "name": "Submit" },
                "timeout_ms": 1000,
                "interval_ms": 50,
                "max_attempts": 4
            }),
            None,
        )
        .unwrap();
        assert_eq!(lost["status"], "target_invalid");
        assert_eq!(lost["matched"], false);
        assert_eq!(lost["attempts"], 2);

        // Timeout / max_attempts enforcement
        let mut to_backend = ScriptedStep50cBackend::new();
        to_backend.control_enabled_after = 99;
        let to = handle_op(
            &to_backend,
            "wait_for_ui_state",
            &json!({
                "hwnd": 0x50C1,
                "expected_pid": 4242,
                "predicate": "control_enabled",
                "selector": { "role": "Button", "name": "Submit" },
                "timeout_ms": 1000,
                "interval_ms": 50,
                "max_attempts": 2
            }),
            None,
        )
        .unwrap();
        assert_eq!(to["status"], "timeout");
        assert_eq!(to["matched"], false);
        assert_eq!(to["attempts"], 2);

        // Cap validation
        assert!(handle_op(
            &backend,
            "wait_for_ui_state",
            &json!({
                "hwnd": 0x50C1,
                "expected_pid": 4242,
                "predicate": "control_present",
                "selector": { "role": "Button", "name": "Submit" },
                "timeout_ms": 20000
            }),
            None,
        )
        .is_err());
    }
    #[test]
    fn step51_capture_element_rejects_changed_bounds_and_reused_hwnd_before_capture() {
        let tmp_dir = std::env::temp_dir().join(format!("smh-step51-recheck-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp_dir);

        // 1. Window bounds shifted between resolve and pre-capture recheck
        let mut shifted = ScriptedStep50cBackend::new();
        shifted.mutate_bounds_after_list = Some(0);
        let err = handle_op(
            &shifted,
            "capture_element",
            &json!({
                "hwnd": 0x50C1,
                "expected_pid": 4242,
                "selector": { "role": "Button", "name": "Submit" }
            }),
            Some(&tmp_dir),
        )
        .expect_err("changed window bounds before capture must fail closed");
        assert!(err.contains("bounds changed before capture"), "unexpected err: {err}");

        // 2. Window class changed (reused HWND) between resolve and pre-capture recheck
        let mut reused = ScriptedStep50cBackend::new();
        reused.mutate_class_after_list = Some(0);
        let err2 = handle_op(
            &reused,
            "capture_element",
            &json!({
                "hwnd": 0x50C1,
                "expected_pid": 4242,
                "selector": { "role": "Button", "name": "Submit" }
            }),
            Some(&tmp_dir),
        )
        .expect_err("reused HWND class change before capture must fail closed");
        assert!(err2.contains("class changed before capture"), "unexpected err: {err2}");

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn step51_wait_for_ui_state_skips_insufficient_budget_and_reports_honest_overshoot() {
        // Attempt 1 takes 140ms against a 180ms timeout -> remaining ~40ms < 100ms MIN_NEW_ATTEMPT_BUDGET_MS
        // -> must skip attempt 2 instead of starting a new COM call past deadline.
        let mut budget_backend = ScriptedStep50cBackend::new();
        budget_backend.control_enabled_after = 99;
        budget_backend.inspect_delay_ms = 140;
        let res = handle_op(
            &budget_backend,
            "wait_for_ui_state",
            &json!({
                "hwnd": 0x50C1,
                "expected_pid": 4242,
                "predicate": "control_enabled",
                "selector": { "role": "Button", "name": "Submit" },
                "timeout_ms": 180,
                "interval_ms": 50,
                "max_attempts": 5
            }),
            None,
        )
        .unwrap();
        assert_eq!(res["status"], "timeout");
        assert_eq!(res["attempts"], 1);
        assert_eq!(res["skipped_due_to_insufficient_budget"], true);
        assert_eq!(res["deadline_semantics"], "best_effort_between_attempts");

        // Attempt 1 itself exceeds 100ms timeout (takes 150ms) -> reports truthful overshoot_ms > 0
        let mut over_backend = ScriptedStep50cBackend::new();
        over_backend.control_enabled_after = 99;
        over_backend.inspect_delay_ms = 150;
        let res2 = handle_op(
            &over_backend,
            "wait_for_ui_state",
            &json!({
                "hwnd": 0x50C1,
                "expected_pid": 4242,
                "predicate": "control_enabled",
                "selector": { "role": "Button", "name": "Submit" },
                "timeout_ms": 100,
                "interval_ms": 50,
                "max_attempts": 5
            }),
            None,
        )
        .unwrap();
        assert_eq!(res2["status"], "timeout");
        assert_eq!(res2["attempts"], 1);
        assert_eq!(res2["skipped_due_to_insufficient_budget"], true);
        assert!(res2["overshoot_ms"].as_u64().unwrap() >= 30);
    }

    #[test]
    fn step54a_find_element_legacy_mode_contract_and_fail_closed() {
        let backend = ScriptedStep50cBackend::new();

        // 1. Default omits legacy_mode -> UIA-only behavior unchanged
        let default_res = handle_op(
            &backend,
            "find_element",
            &json!({
                "hwnd": 0x50C1,
                "expected_pid": 4242,
                "selector": { "role": "Button", "name": "Submit" }
            }),
            None,
        )
        .unwrap();
        assert_eq!(default_res["status"], "unique");
        assert!(default_res.get("legacy_mode").is_none());

        // 2. Invalid legacy_mode rejected
        assert!(handle_op(
            &backend,
            "find_element",
            &json!({
                "hwnd": 0x50C1,
                "expected_pid": 4242,
                "selector": { "role": "Button", "name": "Submit" },
                "legacy_mode": "unknown_mode"
            }),
            None,
        )
        .is_err());

        // 3. msaa_only with automation_id -> explicit unsupported
        let unsup = handle_op(
            &backend,
            "find_element",
            &json!({
                "hwnd": 0x50C1,
                "expected_pid": 4242,
                "selector": { "role": "Button", "automation_id": "btn_submit" },
                "legacy_mode": "msaa_only"
            }),
            None,
        )
        .unwrap();
        assert_eq!(unsup["status"], "unsupported");
        assert_eq!(unsup["found"], false);
        assert_eq!(unsup["provider_used"], "msaa");
        assert_eq!(
            unsup["unsupported_reason"],
            "msaa_does_not_support_automation_id_or_root_scope"
        );

        // 4. msaa_fallback on UIA unique hit -> stays on UIA, does not call MSAA
        let uia_hit = handle_op(
            &backend,
            "find_element",
            &json!({
                "hwnd": 0x50C1,
                "expected_pid": 4242,
                "selector": { "role": "Button", "name": "Submit" },
                "legacy_mode": "msaa_fallback"
            }),
            None,
        )
        .unwrap();
        assert_eq!(uia_hit["status"], "unique");
        assert_eq!(uia_hit["provider_used"], "uia");
        assert_eq!(uia_hit["legacy_fallback_attempted"], false);

        // 5. msaa_fallback on truncated UIA -> fails closed without switching providers
        *backend.truncated.lock().unwrap() = true;
        let trunc = handle_op(
            &backend,
            "find_element",
            &json!({
                "hwnd": 0x50C1,
                "expected_pid": 4242,
                "selector": { "role": "Button", "name": "Missing" },
                "legacy_mode": "msaa_fallback"
            }),
            None,
        )
        .unwrap();
        assert_eq!(trunc["status"], "incomplete");
        assert_eq!(trunc["provider_used"], "uia");
        assert_eq!(trunc["legacy_fallback_attempted"], false);
        assert_eq!(trunc["legacy_fallback_skipped_reason"], "uia_incomplete_fail_closed");

        // 6. STEP-55A: control_hwnd rejected when legacy_mode is off (no silent ignore)
        let err_ch = handle_op(
            &backend,
            "find_element",
            &json!({
                "hwnd": 0x50C1,
                "control_hwnd": 0x50C2,
                "expected_pid": 4242,
                "selector": { "role": "Button", "name": "Submit" }
            }),
            None,
        )
        .expect_err("distinct control_hwnd must be rejected when legacy_mode is off");
        assert!(err_ch.contains("control_hwnd is only supported"));

        // 7. STEP-55A: msaa_only with unsupported role returns 'unsupported', never 'not_found'
        let unsup_role = handle_op(
            &backend,
            "find_element",
            &json!({
                "hwnd": 0x50C1,
                "expected_pid": 4242,
                "selector": { "role": "ComboBox", "name": "Country" },
                "legacy_mode": "msaa_only"
            }),
            None,
        )
        .unwrap();
        assert_eq!(unsup_role["status"], "unsupported");
        assert_eq!(unsup_role["found"], false);
        assert_eq!(unsup_role["unsupported_reason"], "unsupported_msaa_role(ComboBox)");
    }

    #[test]
    fn step60a_virtualized_lookup_validation_and_mock_contract() {
        let backend = crate::mock::MockGuiBackend;
        let err_no_root = handle_find_element(&backend, &json!({
            "hwnd": 1001,
            "expected_pid": 4242,
            "selector": { "name": "RowItem_0450" },
            "virtualized_lookup": true
        })).unwrap_err();
        assert!(err_no_root.contains("root"));

        let err_no_key = handle_find_element(&backend, &json!({
            "hwnd": 1001,
            "expected_pid": 4242,
            "root": { "role": "List", "name": "VirtualList" },
            "selector": { "role": "ListItem", "name_contains": "Row" },
            "virtualized_lookup": true
        })).unwrap_err();
        assert!(err_no_key.contains("selector.name or selector.automation_id"));

        let err_msaa = handle_find_element(&backend, &json!({
            "hwnd": 1001,
            "expected_pid": 4242,
            "root": { "role": "List", "name": "VirtualList" },
            "selector": { "name": "RowItem_0450" },
            "legacy_mode": "msaa_only",
            "virtualized_lookup": true
        })).unwrap_err();
        assert!(err_msaa.contains("msaa_only"));

        let mock_res = handle_find_element(&backend, &json!({
            "hwnd": 1001,
            "expected_pid": 4242,
            "root": { "role": "Document" },
            "selector": { "name": "MissingVirtualItem" },
            "virtualized_lookup": true
        })).unwrap();
        assert_eq!(mock_res["status"], "not_found");
        assert_eq!(mock_res["virtualized_lookup_attempted"], true);
        assert_eq!(mock_res["virtualized_lookup_status"], "unsupported_on_mock");
    }
}