//! Deterministic synthetic input backend for unit and E2E testing.
//! Never injects real mouse/keyboard events or touches real Windows desktops.
//! Never logs or returns raw typed Unicode text.

use crate::backend::{
    evaluate_non_interference_preflight, FocusOutcome, InputBackend, NonInterferencePreflight,
    SessionActivityStatus, UiaPreflightOutcome, VerifiedTarget,
};
use crate::policy::{MouseButton, RectPx, TargetWindowSpec};
use crate::uia::{build_value_observation, is_password_like_control, role_matches_observe_filter, truncate_diag_label, value_observation_error, window_observation_error, UiaCandidateSummary, UiaControlSelector, UiaElementInfo, UiaInvokeObserveOpts, UiaInvokeOutcome, UiaObservedNode, UiaResolutionDiagnostics, UiaSelectOutcome, UiaSetValueObserveOpts, UiaSetValueOutcome, UiaToggleOutcome, UiaValueObservation, UiaWindowObservation, MAX_DIAGNOSTIC_CANDIDATES, MAX_OBSERVE_VALUE_UTF8_BYTES, UIA_DPI_AWARENESS, UIA_TRAVERSAL_VIEW};
use std::env;

#[derive(Debug, Clone)]
pub struct MockWindow {
    pub hwnd: u64,
    pub pid: u32,
    pub title: String,
    pub class_name: String,
    pub bounds_px: RectPx,
    pub is_visible: bool,
    pub is_minimized: bool,
    pub is_enabled: bool,
    pub is_foreground: bool,
    pub is_elevated: bool,
}

#[derive(Debug, Clone)]
pub struct MockUiaControl {
    pub hwnd: u64,
    pub role: String,
    pub name: String,
    pub automation_id: String,
    pub runtime_id: Option<Vec<i32>>,
    pub bounds_px: RectPx,
    pub is_enabled: bool,
    pub is_offscreen: bool,
    pub is_password: bool,
    pub supports_value: bool,
    pub is_read_only: bool,
    pub supports_invoke: bool,
    pub value: String,
    pub simulate_readback_mismatch: bool,
    pub supports_toggle: bool,
    pub toggle_state: String,
    pub tri_state_toggle: bool,
    pub supports_selection_item: bool,
    pub is_selected: bool,
    pub selection_group: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MockEvent {
    MouseMove(i32, i32),
    MouseButton { button: MouseButton, down: bool },
    MouseScroll(i32, i32),
    Key { vk: u16, down: bool },
    Unicode { down: bool }, // intentionally omits raw char to prevent text logging
    ClipboardSet { utf8_bytes: usize, utf16_units: usize }, // intentionally omits raw text
    UiaSetValue { hwnd: u64, automation_id: String, utf8_bytes: usize },
    UiaInvoke { hwnd: u64, automation_id: String },
    UiaToggle { hwnd: u64, automation_id: String },
    UiaSelect { hwnd: u64, automation_id: String },
}

pub struct MockInputBackend {
    pub windows: Vec<MockWindow>,
    pub virtual_bounds: RectPx,
    pub locked_desktop: bool,
    pub fail_after_events: Option<usize>,
    pub drop_foreground_after_events: Option<usize>,
    pub events: Vec<MockEvent>,
    pub injected_down_events: usize,
    pub cursor_pos: Option<(i32, i32)>,
    pub override_cursor_pos: Option<(i32, i32)>,
    pub occluding_hit_target: Option<(u64, u32)>,
    pub permitted_child_hwnd: Option<u64>,
    pub shift_bounds_after_move: Option<(i32, i32)>,
    pub simulate_focus_denied_with_true_return: bool,
    pub clipboard_text: Option<String>,
    pub clipboard_error: Option<String>,
    pub uia_controls: Vec<MockUiaControl>,
    pub session_idle_ms: Option<u64>,
    pub pre_mutate_activity_override: Option<SessionActivityStatus>,
    pub simulate_value_observe_mode: Option<&'static str>,
    pub simulate_window_observe_mode: Option<&'static str>,
}

fn parse_pair_i32(raw: &str) -> Option<(i32, i32)> {
    let mut parts = raw.split(',');
    let a = parts.next()?.trim().parse::<i32>().ok()?;
    let b = parts.next()?.trim().parse::<i32>().ok()?;
    Some((a, b))
}

fn parse_hwnd_pid(raw: &str) -> Option<(u64, u32)> {
    let mut parts = raw.split(',');
    let a = parts.next()?.trim().parse::<u64>().ok()?;
    let b = parts.next()?.trim().parse::<u32>().ok()?;
    Some((a, b))
}

impl MockInputBackend {
    pub fn from_env() -> Self {
        let locked_desktop = env::var("SMH_MOCK_INPUT_LOCKED_DESKTOP").as_deref() == Ok("1");
        let fail_after_events = env::var("SMH_MOCK_INPUT_FAIL_AFTER_EVENTS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok());
        let mut backend = Self::new(locked_desktop, fail_after_events);
        backend.override_cursor_pos = env::var("SMH_MOCK_INPUT_CURSOR_OVERRIDE")
            .ok()
            .and_then(|v| parse_pair_i32(&v));
        backend.occluding_hit_target = env::var("SMH_MOCK_INPUT_OCCLUDED_BY")
            .ok()
            .and_then(|v| parse_hwnd_pid(&v));
        backend.permitted_child_hwnd = env::var("SMH_MOCK_INPUT_PERMITTED_CHILD_HWND")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok());
        backend.shift_bounds_after_move = env::var("SMH_MOCK_INPUT_SHIFT_BOUNDS_AFTER_MOVE")
            .ok()
            .and_then(|v| parse_pair_i32(&v));
        backend
    }

    pub fn new(locked_desktop: bool, fail_after_events: Option<usize>) -> Self {
        Self {
            windows: vec![
                MockWindow {
                    hwnd: 1001,
                    pid: 4242,
                    title: "SMH Synthetic Main Window".into(),
                    class_name: "SmhMockWindow".into(),
                    bounds_px: RectPx {
                        x: 100,
                        y: 120,
                        width: 320,
                        height: 240,
                    },
                    is_visible: true,
                    is_minimized: false,
                    is_enabled: true,
                    is_foreground: true,
                    is_elevated: false,
                },
                MockWindow {
                    hwnd: 1002,
                    pid: 4343,
                    title: "SMH Synthetic HiDPI Window".into(),
                    class_name: "SmhMockHiDpi".into(),
                    bounds_px: RectPx {
                        x: 2000,
                        y: 100,
                        width: 480,
                        height: 320,
                    },
                    is_visible: true,
                    is_minimized: false,
                    is_enabled: true,
                    is_foreground: false,
                    is_elevated: false,
                },
                MockWindow {
                    hwnd: 1003,
                    pid: 4444,
                    title: "SMH Minimized Window".into(),
                    class_name: "SmhMockMin".into(),
                    bounds_px: RectPx {
                        x: 0,
                        y: 0,
                        width: 0,
                        height: 0,
                    },
                    is_visible: true,
                    is_minimized: true,
                    is_enabled: true,
                    is_foreground: false,
                    is_elevated: false,
                },
                MockWindow {
                    hwnd: 1006,
                    pid: 4747,
                    title: "SMH Hidden Window".into(),
                    class_name: "SmhMockHidden".into(),
                    bounds_px: RectPx {
                        x: 50,
                        y: 50,
                        width: 300,
                        height: 200,
                    },
                    is_visible: false,
                    is_minimized: false,
                    is_enabled: true,
                    is_foreground: false,
                    is_elevated: false,
                },
                MockWindow {
                    hwnd: 1008,
                    pid: 4949,
                    title: "SMH Elevated Admin Window".into(),
                    class_name: "SmhMockElevated".into(),
                    bounds_px: RectPx {
                        x: 150,
                        y: 150,
                        width: 400,
                        height: 300,
                    },
                    is_visible: true,
                    is_minimized: false,
                    is_enabled: true,
                    is_foreground: true,
                    is_elevated: true,
                },
            ],
            virtual_bounds: RectPx {
                x: -1920,
                y: -200,
                width: 6400,
                height: 1640,
            },
            locked_desktop,
            fail_after_events,

            drop_foreground_after_events: None,
            events: Vec::new(),
            injected_down_events: 0,
            cursor_pos: None,
            override_cursor_pos: None,
            occluding_hit_target: None,
            permitted_child_hwnd: None,
            shift_bounds_after_move: None,
            simulate_focus_denied_with_true_return: false,
            clipboard_text: None,
            clipboard_error: None,
            session_idle_ms: Some(5_000),
            pre_mutate_activity_override: None,
            simulate_value_observe_mode: None,
            simulate_window_observe_mode: None,
            uia_controls: vec![
                MockUiaControl {
                    hwnd: 1002,
                    role: "Edit".into(),
                    name: "Draft Input".into(),
                    automation_id: "draft_box".into(),
                    runtime_id: Some(vec![42, 1001, 1]),
                    bounds_px: RectPx { x: 2020, y: 140, width: 300, height: 40 },
                    is_enabled: true,
                    is_offscreen: false,
                    is_password: false,
                    supports_value: true,
                    is_read_only: false,
                    supports_invoke: false,
                    value: String::new(),
                    simulate_readback_mismatch: false,
                    supports_toggle: false,
                    toggle_state: String::new(),
                    tri_state_toggle: false,
                    supports_selection_item: false,
                    is_selected: false,
                    selection_group: None,
                },
                MockUiaControl {
                    hwnd: 1002,
                    role: "Edit".into(),
                    name: "Account Password".into(),
                    automation_id: "pw_box".into(),
                    runtime_id: None,
                    bounds_px: RectPx { x: 2020, y: 190, width: 300, height: 40 },
                    is_enabled: true,
                    is_offscreen: false,
                    is_password: true,
                    supports_value: true,
                    is_read_only: false,
                    supports_invoke: false,
                    value: String::new(),
                    simulate_readback_mismatch: false,
                    supports_toggle: false,
                    toggle_state: String::new(),
                    tri_state_toggle: false,
                    supports_selection_item: false,
                    is_selected: false,
                    selection_group: None,
                },
                MockUiaControl {
                    hwnd: 1002,
                    role: "Edit".into(),
                    name: "ReadOnly Field".into(),
                    automation_id: "ro_box".into(),
                    runtime_id: Some(vec![42, 1001, 3]),
                    bounds_px: RectPx { x: 2020, y: 240, width: 300, height: 40 },
                    is_enabled: true,
                    is_offscreen: false,
                    is_password: false,
                    supports_value: true,
                    is_read_only: true,
                    supports_invoke: false,
                    value: "locked".into(),
                    simulate_readback_mismatch: false,
                    supports_toggle: false,
                    toggle_state: String::new(),
                    tri_state_toggle: false,
                    supports_selection_item: false,
                    is_selected: false,
                    selection_group: None,
                },
                MockUiaControl {
                    hwnd: 1002,
                    role: "Button".into(),
                    name: "Submit".into(),
                    automation_id: "submit_btn".into(),
                    runtime_id: Some(vec![42, 1001, 4]),
                    bounds_px: RectPx { x: 2340, y: 140, width: 80, height: 40 },
                    is_enabled: true,
                    is_offscreen: false,
                    is_password: false,
                    supports_value: false,
                    is_read_only: true,
                    supports_invoke: true,
                    value: String::new(),
                    simulate_readback_mismatch: false,
                    supports_toggle: false,
                    toggle_state: String::new(),
                    tri_state_toggle: false,
                    supports_selection_item: false,
                    is_selected: false,
                    selection_group: None,
                },
                MockUiaControl {
                    hwnd: 1002,
                    role: "Button".into(),
                    name: "Disabled Action".into(),
                    automation_id: "disabled_btn".into(),
                    runtime_id: Some(vec![42, 1001, 5]),
                    bounds_px: RectPx { x: 2340, y: 190, width: 80, height: 40 },
                    is_enabled: false,
                    is_offscreen: false,
                    is_password: false,
                    supports_value: false,
                    is_read_only: true,
                    supports_invoke: true,
                    value: String::new(),
                    simulate_readback_mismatch: false,
                    supports_toggle: false,
                    toggle_state: String::new(),
                    tri_state_toggle: false,
                    supports_selection_item: false,
                    is_selected: false,
                    selection_group: None,
                },
                MockUiaControl {
                    hwnd: 1002,
                    role: "CheckBox".into(),
                    name: "Enable Sync".into(),
                    automation_id: "sync_chk".into(),
                    runtime_id: Some(vec![42, 1001, 6]),
                    bounds_px: RectPx { x: 2020, y: 390, width: 180, height: 32 },
                    is_enabled: true,
                    is_offscreen: false,
                    is_password: false,
                    supports_value: false,
                    is_read_only: false,
                    supports_invoke: false,
                    value: String::new(),
                    simulate_readback_mismatch: false,
                    supports_toggle: true,
                    toggle_state: "off".into(),
                    tri_state_toggle: true,
                    supports_selection_item: false,
                    is_selected: false,
                    selection_group: None,
                },
                MockUiaControl {
                    hwnd: 1002,
                    role: "CheckBox".into(),
                    name: "Hidden Toggle".into(),
                    automation_id: "hidden_chk".into(),
                    runtime_id: Some(vec![42, 1001, 7]),
                    bounds_px: RectPx { x: 2020, y: 430, width: 180, height: 32 },
                    is_enabled: true,
                    is_offscreen: true,
                    is_password: false,
                    supports_value: false,
                    is_read_only: false,
                    supports_invoke: false,
                    value: String::new(),
                    simulate_readback_mismatch: false,
                    supports_toggle: true,
                    toggle_state: "off".into(),
                    tri_state_toggle: false,
                    supports_selection_item: false,
                    is_selected: false,
                    selection_group: None,
                },
                MockUiaControl {
                    hwnd: 1002,
                    role: "CheckBox".into(),
                    name: "Disabled Toggle".into(),
                    automation_id: "disabled_chk".into(),
                    runtime_id: Some(vec![42, 1001, 8]),
                    bounds_px: RectPx { x: 2020, y: 470, width: 180, height: 32 },
                    is_enabled: false,
                    is_offscreen: false,
                    is_password: false,
                    supports_value: false,
                    is_read_only: false,
                    supports_invoke: false,
                    value: String::new(),
                    simulate_readback_mismatch: false,
                    supports_toggle: true,
                    toggle_state: "off".into(),
                    tri_state_toggle: false,
                    supports_selection_item: false,
                    is_selected: false,
                    selection_group: None,
                },
                MockUiaControl {
                    hwnd: 1002,
                    role: "RadioButton".into(),
                    name: "Option A".into(),
                    automation_id: "opt_a".into(),
                    runtime_id: Some(vec![42, 1001, 9]),
                    bounds_px: RectPx { x: 2020, y: 510, width: 140, height: 32 },
                    is_enabled: true,
                    is_offscreen: false,
                    is_password: false,
                    supports_value: false,
                    is_read_only: false,
                    supports_invoke: false,
                    value: String::new(),
                    simulate_readback_mismatch: false,
                    supports_toggle: false,
                    toggle_state: String::new(),
                    tri_state_toggle: false,
                    supports_selection_item: true,
                    is_selected: false,
                    selection_group: Some("opts".into()),
                },
                MockUiaControl {
                    hwnd: 1002,
                    role: "RadioButton".into(),
                    name: "Option B".into(),
                    automation_id: "opt_b".into(),
                    runtime_id: Some(vec![42, 1001, 10]),
                    bounds_px: RectPx { x: 2170, y: 510, width: 140, height: 32 },
                    is_enabled: true,
                    is_offscreen: false,
                    is_password: false,
                    supports_value: false,
                    is_read_only: false,
                    supports_invoke: false,
                    value: String::new(),
                    simulate_readback_mismatch: false,
                    supports_toggle: false,
                    toggle_state: String::new(),
                    tri_state_toggle: false,
                    supports_selection_item: true,
                    is_selected: true,
                    selection_group: Some("opts".into()),
                },
            ],
        }
    }

    fn check_fault(&mut self, is_release: bool) -> Result<(), String> {
        if is_release {
            // Release events always succeed so HoldTracker cleanup completes.
            return Ok(());
        }
        if let Some(limit) = self.fail_after_events {
            if self.injected_down_events >= limit {
                return Err(
                    "simulated focus change / target lost during input sequence".to_string()
                );
            }
        }
        self.injected_down_events += 1;
        if let Some(drop_at) = self.drop_foreground_after_events {
            if self.injected_down_events >= drop_at {
                for w in &mut self.windows {
                    w.is_foreground = false;
                }
            }
        }
        Ok(())
    }
}

impl InputBackend for MockInputBackend {
    fn backend_kind(&self) -> &'static str {
        "mock_synthetic"
    }

    fn is_mock(&self) -> bool {
        true
    }

    fn is_native_gated(&self) -> bool {
        false
    }

    fn session_activity_status(&self) -> SessionActivityStatus {
        let fg = self.windows.iter().find(|w| w.is_foreground);
        SessionActivityStatus {
            foreground_hwnd: fg.map(|w| w.hwnd).unwrap_or(0),
            foreground_pid: fg.map(|w| w.pid),
            session_idle_ms: self.session_idle_ms,
            idle_source: "mock",
            idle_includes_injected_input: true,
            idle_non_atomic_hint: true,
        }
    }

    fn virtual_desktop_bounds(&self) -> Result<RectPx, String> {
        Ok(self.virtual_bounds)
    }

    fn verify_desktop_session(&self) -> Result<(), String> {
        if self.locked_desktop {
            return Err(
                "interactive desktop is unavailable, locked, or on a secure desktop".to_string(),
            );
        }
        Ok(())
    }

    fn verify_desktop_pointer_point(
        &self,
        expected_abs_x: i32,
        expected_abs_y: i32,
    ) -> Result<(), String> {
        self.verify_desktop_session()?;
        let (cx, cy) = self
            .override_cursor_pos
            .or(self.cursor_pos)
            .ok_or_else(|| "actual cursor position is unknown (failing closed)".to_string())?;
        if cx.abs_diff(expected_abs_x) > 1 || cy.abs_diff(expected_abs_y) > 1 {
            return Err(format!(
                "actual cursor position ({cx}, {cy}) does not match expected desktop point ({expected_abs_x}, {expected_abs_y})"
            ));
        }
        crate::policy::resolve_desktop_point(&self.virtual_bounds, "screen_physical", cx, cy)?;
        if let Some((hit_hwnd, _hit_pid)) = self.occluding_hit_target {
            if self
                .windows
                .iter()
                .any(|w| w.hwnd == hit_hwnd && w.is_elevated)
            {
                return Err(format!(
                    "pointer target hwnd {hit_hwnd} belongs to an elevated/protected process (UIPI/elevation bypass is disallowed)"
                ));
            }
        }
        Ok(())
    }

    fn verify_desktop_foreground(&self) -> Result<Option<VerifiedTarget>, String> {
        self.verify_desktop_session()?;
        let Some(w) = self.windows.iter().find(|w| w.is_foreground) else {
            return Ok(None);
        };
        if w.is_elevated {
            return Err(format!(
                "foreground window hwnd {} belongs to an elevated/protected process (UIPI/elevation bypass is disallowed)",
                w.hwnd
            ));
        }
        Ok(Some(VerifiedTarget {
            hwnd: w.hwnd,
            pid: w.pid,
            title: w.title.clone(),
            class_name: w.class_name.clone(),
            bounds_px: w.bounds_px,
        }))
    }

    fn focus_window(
        &mut self,
        hwnd: u64,
        expected_pid: Option<u32>,
        restore_if_minimized: bool,
    ) -> Result<FocusOutcome, String> {
        self.verify_desktop_session()?;
        if hwnd == 0 {
            return Err("focus_window requires non-zero hwnd".to_string());
        }
        let Some(idx) = self.windows.iter().position(|w| w.hwnd == hwnd) else {
            return Err(format!("unknown or inaccessible target window hwnd: {hwnd}"));
        };
        let w = &self.windows[idx];
        if !w.is_visible {
            return Err(format!(
                "target window hwnd {hwnd} is hidden and cannot be focused"
            ));
        }
        if !w.is_enabled {
            return Err(format!(
                "target window hwnd {hwnd} is disabled and cannot be focused"
            ));
        }
        if w.is_elevated {
            return Err(format!(
                "target window hwnd {hwnd} belongs to an elevated/protected process (UIPI/elevation bypass is disallowed)"
            ));
        }
        if let Some(exp_pid) = expected_pid {
            if w.pid != exp_pid {
                return Err(format!(
                    "target window hwnd {hwnd} pid mismatch (expected {exp_pid}, actual {})",
                    w.pid
                ));
            }
        }
        if w.is_minimized && !restore_if_minimized {
            return Err(format!(
                "target window hwnd {hwnd} is minimized (set restore_if_minimized=true to restore)"
            ));
        }
        let fg_before = self.windows.iter().find(|w| w.is_foreground).map(|w| w.hwnd).unwrap_or(0);
        if self.simulate_focus_denied_with_true_return {
            let fg_after = fg_before;
            if !crate::win32::focus_promotion_succeeded(hwnd, fg_after) {
                return Err(format!(
                    "Windows did not promote hwnd {hwnd} to foreground (set_foreground_returned=true, foreground_before_hwnd={fg_before}, foreground_after_hwnd={fg_after}; foreground lock active)"
                ));
            }
        }
        for (i, win) in self.windows.iter_mut().enumerate() {
            win.is_foreground = i == idx;
            if i == idx && win.is_minimized && restore_if_minimized {
                win.is_minimized = false;
                if win.bounds_px.width == 0 || win.bounds_px.height == 0 {
                    win.bounds_px = RectPx {
                        x: 120,
                        y: 120,
                        width: 640,
                        height: 480,
                    };
                }
            }
        }
        let focused = &self.windows[idx];
        Ok(FocusOutcome {
            target: VerifiedTarget {
                hwnd: focused.hwnd,
                pid: focused.pid,
                title: focused.title.clone(),
                class_name: focused.class_name.clone(),
                bounds_px: focused.bounds_px,
            },
            foreground_before_hwnd: fg_before,
            foreground_after_hwnd: focused.hwnd,
            set_foreground_returned: true,
            foreground_verified: true,
        })
    }

    fn verify_session_and_target(
        &self,
        target: &TargetWindowSpec,
    ) -> Result<VerifiedTarget, String> {
        if self.locked_desktop {
            return Err(
                "interactive desktop is unavailable, locked, or on a secure desktop".to_string(),
            );
        }
        if target.hwnd == 0 || target.expected_pid == 0 {
            return Err("target hwnd and expected_pid must be non-zero".to_string());
        }
        let Some(w) = self.windows.iter().find(|w| w.hwnd == target.hwnd) else {
            return Err(format!(
                "unknown or inaccessible target window hwnd: {}",
                target.hwnd
            ));
        };
        if !w.is_visible {
            return Err(format!(
                "target window hwnd {} is hidden and cannot receive input",
                target.hwnd
            ));
        }
        if w.is_minimized {
            return Err(format!(
                "target window hwnd {} is minimized and cannot receive input",
                target.hwnd
            ));
        }
        if !w.is_enabled {
            return Err(format!(
                "target window hwnd {} is disabled and cannot receive input",
                target.hwnd
            ));
        }
        if !w.is_foreground {
            return Err(format!(
                "target window hwnd {} is not the foreground window (background input is disallowed)",
                target.hwnd
            ));
        }
        if w.is_elevated {
            return Err(format!(
                "target window hwnd {} belongs to an elevated/protected process (UIPI/elevation bypass is disallowed)",
                target.hwnd
            ));
        }
        if w.pid != target.expected_pid {
            return Err(format!(
                "target window hwnd {} pid mismatch (expected {}, actual {})",
                target.hwnd, target.expected_pid, w.pid
            ));
        }
        if let Some(ref exp_title) = target.expected_title {
            if &w.title != exp_title {
                return Err(format!(
                    "target window hwnd {} title changed (stale target)",
                    target.hwnd
                ));
            }
        }
        if let Some(ref exp_class) = target.expected_class {
            if &w.class_name != exp_class {
                return Err(format!(
                    "target window hwnd {} class_name changed (stale target)",
                    target.hwnd
                ));
            }
        }
        if let Some(exp_bounds) = target.expected_bounds_px {
            if w.bounds_px != exp_bounds {
                return Err(format!(
                    "target window hwnd {} bounds changed (stale target)",
                    target.hwnd
                ));
            }
        }
        Ok(VerifiedTarget {
            hwnd: w.hwnd,
            pid: w.pid,
            title: w.title.clone(),
            class_name: w.class_name.clone(),
            bounds_px: w.bounds_px,
        })
    }

    fn verify_pointer_recipient(
        &self,
        target: &TargetWindowSpec,
        expected_abs_x: i32,
        expected_abs_y: i32,
        expected_bounds: &RectPx,
    ) -> Result<(), String> {
        let fresh = self.verify_session_and_target(target)?;
        if fresh.bounds_px != *expected_bounds {
            return Err(format!(
                "target window hwnd {} geometry changed before pointer dispatch (failing closed)",
                target.hwnd
            ));
        }
        let (cx, cy) = self
            .override_cursor_pos
            .or(self.cursor_pos)
            .ok_or_else(|| "actual cursor position is unknown (failing closed)".to_string())?;
        if cx.abs_diff(expected_abs_x) > 1 || cy.abs_diff(expected_abs_y) > 1 {
            return Err(format!(
                "actual cursor position ({cx}, {cy}) does not match expected target point ({expected_abs_x}, {expected_abs_y})"
            ));
        }
        crate::policy::resolve_target_point(&fresh.bounds_px, "screen_physical", cx, cy).map_err(
            |_| {
                "actual cursor position is outside fresh target window bounds (failing closed)"
                    .to_string()
            },
        )?;
        if let Some((hit_hwnd, hit_pid)) = self.occluding_hit_target {
            let belongs = (hit_hwnd == target.hwnd || self.permitted_child_hwnd == Some(hit_hwnd))
                && hit_pid == target.expected_pid;
            if !belongs {
                return Err(format!(
                    "pointer hit target (hwnd={hit_hwnd}, pid={hit_pid}) does not belong to pinned window hwnd {} or a permitted child (occluded or redirected)",
                    target.hwnd
                ));
            }
        }
        Ok(())
    }

    fn send_mouse_move(&mut self, abs_x: i32, abs_y: i32) -> Result<(), String> {
        self.check_fault(false)?;
        self.cursor_pos = Some((abs_x, abs_y));
        self.events.push(MockEvent::MouseMove(abs_x, abs_y));
        if let Some((dx, dy)) = self.shift_bounds_after_move.take() {
            if let Some(w) = self
                .windows
                .iter_mut()
                .find(|w| w.is_foreground && !w.is_elevated)
            {
                w.bounds_px.x = w.bounds_px.x.saturating_add(dx);
                w.bounds_px.y = w.bounds_px.y.saturating_add(dy);
            }
        }
        Ok(())
    }

    fn send_mouse_button(&mut self, button: MouseButton, down: bool) -> Result<(), String> {
        self.check_fault(!down)?;
        self.events.push(MockEvent::MouseButton { button, down });
        Ok(())
    }

    fn send_mouse_scroll(&mut self, delta_x: i32, delta_y: i32) -> Result<(), String> {
        self.check_fault(false)?;
        self.events.push(MockEvent::MouseScroll(delta_x, delta_y));
        Ok(())
    }

    fn send_key(&mut self, vk: u16, down: bool) -> Result<(), String> {
        self.check_fault(!down)?;
        self.events.push(MockEvent::Key { vk, down });
        Ok(())
    }

    fn send_unicode_char_tap(&mut self, ch: char) -> Result<usize, String> {
        let seq = crate::policy::unicode_tap_utf16_sequence(ch);
        for &(_unit, down) in &seq {
            self.check_fault(!down)?;
            self.events.push(MockEvent::Unicode { down });
        }
        Ok(seq.len())
    }

    fn set_clipboard_text(&mut self, text: &str) -> Result<(), String> {
        if self.locked_desktop {
            return Err(
                "interactive desktop is unavailable, locked, or on a secure desktop".to_string(),
            );
        }
        if let Some(ref err) = self.clipboard_error {
            return Err(err.clone());
        }
        let encoded = crate::policy::encode_clipboard_utf16_nul(text)?;
        let utf16_units = encoded.len().saturating_sub(1);
        let decoded = crate::policy::decode_clipboard_utf16_nul(&encoded)?;
        let utf8_bytes = decoded.len();
        self.clipboard_text = Some(decoded);
        self.events.push(MockEvent::ClipboardSet {
            utf8_bytes,
            utf16_units,
        });
        Ok(())
    }

    fn get_clipboard_text(&self) -> Result<Option<String>, String> {
        if self.locked_desktop {
            return Err(
                "interactive desktop is unavailable, locked, or on a secure desktop".to_string(),
            );
        }
        if let Some(ref err) = self.clipboard_error {
            return Err(err.clone());
        }
        match &self.clipboard_text {
            None => Ok(None),
            Some(text) => {
                let encoded = crate::policy::encode_clipboard_utf16_nul(text)?;
                let decoded = crate::policy::decode_clipboard_utf16_nul(&encoded)?;
                                Ok(Some(decoded))
            }
        }
    }

    fn uia_set_value(
        &mut self,
        target: &TargetWindowSpec,
        selector: &UiaControlSelector,
        value: &str,
        _timeout_ms: u64,
        preflight: &NonInterferencePreflight,
        pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
    ) -> Result<UiaPreflightOutcome<(VerifiedTarget, bool, UiaSetValueOutcome)>, String> {
        if self.locked_desktop {
            return Err("interactive desktop is unavailable, locked, or on a secure desktop".to_string());
        }
        let win = self.windows.iter().find(|w| w.hwnd == target.hwnd)
            .ok_or_else(|| format!("target window hwnd {} does not exist", target.hwnd))?
            .clone();
        if !win.is_visible || win.is_minimized || !win.is_enabled || win.is_elevated {
            return Err(format!("target window hwnd {} is unavailable or elevated", target.hwnd));
        }
        if win.pid != target.expected_pid {
            return Err(format!("target window hwnd {} pid mismatch: actual {}, expected {}", target.hwnd, win.pid, target.expected_pid));
        }
        let matching_indices: Vec<usize> = self.uia_controls.iter().enumerate()
            .filter(|(_, c)| {
                c.hwnd == target.hwnd
                    && !c.is_offscreen
                    && !c.is_password
                    && c.role.eq_ignore_ascii_case(selector.role.trim())
                    && selector.name.as_ref().is_none_or(|n| &c.name == n)
                    && selector.automation_id.as_ref().is_none_or(|a| &c.automation_id == a)
                    && selector.expected_bounds_px.is_none_or(|b| c.bounds_px == b)
                    && selector.expected_runtime_id.as_deref().is_none_or(|r| r.is_empty() || c.runtime_id.as_deref() == Some(r))
            })
            .map(|(i, _)| i)
            .collect();
        if matching_indices.is_empty() {
            let role_candidates: Vec<UiaCandidateSummary> = self.uia_controls.iter()
                .filter(|c| c.hwnd == target.hwnd && c.role.eq_ignore_ascii_case(selector.role.trim()))
                .take(MAX_DIAGNOSTIC_CANDIDATES)
                .map(|c| UiaCandidateSummary {
                    role: c.role.clone(),
                    name: if c.is_password || is_password_like_control(&c.role, &c.name) { String::new() } else { truncate_diag_label(&c.name, 48) },
                    automation_id: if c.is_password { String::new() } else { truncate_diag_label(&c.automation_id, 48) },
                    bounds_px: c.bounds_px,
                    offscreen_hr: "0x00000000".to_string(),
                    is_offscreen: c.is_offscreen,
                    password_hr: "0x00000000".to_string(),
                    is_password: c.is_password,
                    target_pattern_supported: Some(c.supports_value || c.supports_invoke),
                })
                .collect();
            let diag = UiaResolutionDiagnostics {
                traversal_view: UIA_TRAVERSAL_VIEW.to_string(),
                dpi_awareness: UIA_DPI_AWARENESS.to_string(),
                total_descendants: self.uia_controls.iter().filter(|c| c.hwnd == target.hwnd).count(),
                role_matches: role_candidates.len(),
                offscreen_or_hr_skipped: role_candidates.iter().filter(|c| c.is_offscreen).count(),
                password_or_hr_skipped: role_candidates.iter().filter(|c| c.is_password).count(),
                name_matches: 0,
                automation_id_matches: 0,
                bounds_matches: 0,
                final_matches: 0,
                sample_candidates: role_candidates,
            };
            return Err(format!("no matching visible non-password UIA control found in hwnd {} ({})", target.hwnd, diag.compact_summary()));
        }
        if matching_indices.len() > 1 {
            return Err(format!("ambiguous UIA selector matched {} controls in hwnd {}", matching_indices.len(), target.hwnd));
        }
        {
            let ctrl = &self.uia_controls[matching_indices[0]];
            if is_password_like_control(&ctrl.role, &ctrl.name) {
                return Err("refused uia_set_value on password-like control".to_string());
            }
            if !ctrl.is_enabled {
                return Err("target UIA control is disabled".to_string());
            }
            if !ctrl.supports_value {
                return Err("target UIA control does not support ValuePattern".to_string());
            }
            if ctrl.is_read_only {
                return Err("target UIA control ValuePattern is read-only".to_string());
            }
        }
        pre_mutate_recheck()?;
        if preflight.is_enabled() {
            let activity = self
                .pre_mutate_activity_override
                .clone()
                .unwrap_or_else(|| self.session_activity_status());
            if let Err(denial) = evaluate_non_interference_preflight(
                &activity,
                target.hwnd,
                preflight,
                "pre_mutation_recheck",
            ) {
                return Ok(UiaPreflightOutcome::Denied(denial));
            }
        }
        let ctrl = &mut self.uia_controls[matching_indices[0]];
        let stored = if ctrl.simulate_readback_mismatch {
            value.chars().take(value.chars().count().saturating_sub(1)).collect::<String>()
        } else {
            value.to_string()
        };
        ctrl.value = stored.clone();
        pre_mutate_recheck()?;
        let info = UiaElementInfo {
            role: ctrl.role.clone(),
            name: ctrl.name.clone(),
            automation_id: ctrl.automation_id.clone(),
            bounds_px: ctrl.bounds_px,
        };
        let auto_id = ctrl.automation_id.clone();
        self.events.push(MockEvent::UiaSetValue { hwnd: target.hwnd, automation_id: auto_id, utf8_bytes: value.len() });
        let fg_hwnd = self.windows.iter().find(|w| w.is_foreground).map(|w| w.hwnd).unwrap_or(0);
        let diag = UiaResolutionDiagnostics {
            traversal_view: UIA_TRAVERSAL_VIEW.to_string(),
            dpi_awareness: UIA_DPI_AWARENESS.to_string(),
            total_descendants: self.uia_controls.iter().filter(|c| c.hwnd == target.hwnd).count(),
            role_matches: 1,
            offscreen_or_hr_skipped: 0,
            password_or_hr_skipped: 0,
            name_matches: usize::from(selector.name.is_some()),
            automation_id_matches: usize::from(selector.automation_id.is_some()),
            bounds_matches: usize::from(selector.expected_bounds_px.is_some()),
            final_matches: 1,
            sample_candidates: vec![UiaCandidateSummary {
                role: info.role.clone(),
                name: truncate_diag_label(&info.name, 48),
                automation_id: truncate_diag_label(&info.automation_id, 48),
                bounds_px: info.bounds_px,
                offscreen_hr: "0x00000000".to_string(),
                is_offscreen: false,
                password_hr: "0x00000000".to_string(),
                is_password: false,
                target_pattern_supported: Some(true),
            }],
        };
        let matches = stored == value;
        Ok(UiaPreflightOutcome::Executed((
            VerifiedTarget { hwnd: win.hwnd, pid: win.pid, title: win.title, class_name: win.class_name, bounds_px: win.bounds_px },
            win.is_foreground,
            UiaSetValueOutcome {
                element: info,
                written_utf8_bytes: value.len(),
                readback_utf8_bytes: stored.len(),
                verified_value_matches: matches,
                immediate_readback_matches: matches,
                readback_scope: "same_com_element_immediate",
                independent_verification_required: true,
                foreground_before_hwnd: fg_hwnd,
                foreground_after_hwnd: fg_hwnd,
                foreground_changed: false,
                diagnostics: diag,
                elapsed_ms: 1,
            },
        )))
    }

    fn uia_invoke(
        &mut self,
        target: &TargetWindowSpec,
        selector: &UiaControlSelector,
        _timeout_ms: u64,
        preflight: &NonInterferencePreflight,
        pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
    ) -> Result<UiaPreflightOutcome<(VerifiedTarget, bool, UiaInvokeOutcome)>, String> {
        if self.locked_desktop {
            return Err("interactive desktop is unavailable, locked, or on a secure desktop".to_string());
        }
        let win = self.windows.iter().find(|w| w.hwnd == target.hwnd)
            .ok_or_else(|| format!("target window hwnd {} does not exist", target.hwnd))?
            .clone();
        if !win.is_visible || win.is_minimized || !win.is_enabled || win.is_elevated {
            return Err(format!("target window hwnd {} is unavailable or elevated", target.hwnd));
        }
        if win.pid != target.expected_pid {
            return Err(format!("target window hwnd {} pid mismatch: actual {}, expected {}", target.hwnd, win.pid, target.expected_pid));
        }
        let matching_indices: Vec<usize> = self.uia_controls.iter().enumerate()
            .filter(|(_, c)| {
                c.hwnd == target.hwnd
                    && !c.is_offscreen
                    && !c.is_password
                    && c.role.eq_ignore_ascii_case(selector.role.trim())
                    && selector.name.as_ref().is_none_or(|n| &c.name == n)
                    && selector.automation_id.as_ref().is_none_or(|a| &c.automation_id == a)
                    && selector.expected_bounds_px.is_none_or(|b| c.bounds_px == b)
                    && selector.expected_runtime_id.as_deref().is_none_or(|r| r.is_empty() || c.runtime_id.as_deref() == Some(r))
            })
            .map(|(i, _)| i)
            .collect();
        if matching_indices.is_empty() {
            let role_candidates: Vec<UiaCandidateSummary> = self.uia_controls.iter()
                .filter(|c| c.hwnd == target.hwnd && c.role.eq_ignore_ascii_case(selector.role.trim()))
                .take(MAX_DIAGNOSTIC_CANDIDATES)
                .map(|c| UiaCandidateSummary {
                    role: c.role.clone(),
                    name: if c.is_password || is_password_like_control(&c.role, &c.name) { String::new() } else { truncate_diag_label(&c.name, 48) },
                    automation_id: if c.is_password { String::new() } else { truncate_diag_label(&c.automation_id, 48) },
                    bounds_px: c.bounds_px,
                    offscreen_hr: "0x00000000".to_string(),
                    is_offscreen: c.is_offscreen,
                    password_hr: "0x00000000".to_string(),
                    is_password: c.is_password,
                    target_pattern_supported: Some(c.supports_value || c.supports_invoke),
                })
                .collect();
            let diag = UiaResolutionDiagnostics {
                traversal_view: UIA_TRAVERSAL_VIEW.to_string(),
                dpi_awareness: UIA_DPI_AWARENESS.to_string(),
                total_descendants: self.uia_controls.iter().filter(|c| c.hwnd == target.hwnd).count(),
                role_matches: role_candidates.len(),
                offscreen_or_hr_skipped: role_candidates.iter().filter(|c| c.is_offscreen).count(),
                password_or_hr_skipped: role_candidates.iter().filter(|c| c.is_password).count(),
                name_matches: 0,
                automation_id_matches: 0,
                bounds_matches: 0,
                final_matches: 0,
                sample_candidates: role_candidates,
            };
            return Err(format!("no matching visible non-password UIA control found in hwnd {} ({})", target.hwnd, diag.compact_summary()));
        }
        if matching_indices.len() > 1 {
            return Err(format!("ambiguous UIA selector matched {} controls in hwnd {}", matching_indices.len(), target.hwnd));
        }
        let ctrl = &self.uia_controls[matching_indices[0]];
        if !ctrl.is_enabled {
            return Err("target UIA control is disabled".to_string());
        }
        if !ctrl.supports_invoke {
            return Err("target UIA control does not support InvokePattern".to_string());
        }
        let info = UiaElementInfo {
            role: ctrl.role.clone(),
            name: ctrl.name.clone(),
            automation_id: ctrl.automation_id.clone(),
            bounds_px: ctrl.bounds_px,
        };
        let auto_id = ctrl.automation_id.clone();
        pre_mutate_recheck()?;
        if preflight.is_enabled() {
            let activity = self
                .pre_mutate_activity_override
                .clone()
                .unwrap_or_else(|| self.session_activity_status());
            if let Err(denial) = evaluate_non_interference_preflight(
                &activity,
                target.hwnd,
                preflight,
                "pre_mutation_recheck",
            ) {
                return Ok(UiaPreflightOutcome::Denied(denial));
            }
        }
        self.events.push(MockEvent::UiaInvoke { hwnd: target.hwnd, automation_id: auto_id });
        let fg_hwnd = self.windows.iter().find(|w| w.is_foreground).map(|w| w.hwnd).unwrap_or(0);
        let diag = UiaResolutionDiagnostics {
            traversal_view: UIA_TRAVERSAL_VIEW.to_string(),
            dpi_awareness: UIA_DPI_AWARENESS.to_string(),
            total_descendants: self.uia_controls.iter().filter(|c| c.hwnd == target.hwnd).count(),
            role_matches: 1,
            offscreen_or_hr_skipped: 0,
            password_or_hr_skipped: 0,
            name_matches: usize::from(selector.name.is_some()),
            automation_id_matches: usize::from(selector.automation_id.is_some()),
            bounds_matches: usize::from(selector.expected_bounds_px.is_some()),
            final_matches: 1,
            sample_candidates: vec![UiaCandidateSummary {
                role: info.role.clone(),
                name: truncate_diag_label(&info.name, 48),
                automation_id: truncate_diag_label(&info.automation_id, 48),
                bounds_px: info.bounds_px,
                offscreen_hr: "0x00000000".to_string(),
                is_offscreen: false,
                password_hr: "0x00000000".to_string(),
                is_password: false,
                target_pattern_supported: Some(true),
            }],
        };
        Ok(UiaPreflightOutcome::Executed((
            VerifiedTarget { hwnd: win.hwnd, pid: win.pid, title: win.title, class_name: win.class_name, bounds_px: win.bounds_px },
            win.is_foreground,
            UiaInvokeOutcome {
                element: info,
                foreground_before_hwnd: fg_hwnd,
                foreground_after_hwnd: fg_hwnd,
                foreground_changed: false,
                diagnostics: diag,
                elapsed_ms: 1,
            },
        )))
    }

    fn uia_toggle(
        &mut self,
        target: &TargetWindowSpec,
        selector: &UiaControlSelector,
        _timeout_ms: u64,
        preflight: &NonInterferencePreflight,
        pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
    ) -> Result<UiaPreflightOutcome<(VerifiedTarget, bool, UiaToggleOutcome)>, String> {
        if self.locked_desktop {
            return Err("interactive desktop is unavailable, locked, or on a secure desktop".to_string());
        }
        let win = self
            .windows
            .iter()
            .find(|w| w.hwnd == target.hwnd)
            .ok_or_else(|| format!("target window hwnd {} does not exist", target.hwnd))?
            .clone();
        if !win.is_visible || win.is_minimized || !win.is_enabled || win.is_elevated {
            return Err(format!("target window hwnd {} is unavailable or elevated", target.hwnd));
        }
        if win.pid != target.expected_pid {
            return Err(format!(
                "target window hwnd {} pid mismatch: actual {}, expected {}",
                target.hwnd, win.pid, target.expected_pid
            ));
        }
        let was_fg = win.is_foreground;
        let verified = VerifiedTarget {
            hwnd: win.hwnd,
            pid: win.pid,
            class_name: win.class_name.clone(),
            title: win.title.clone(),
            bounds_px: win.bounds_px,
        };
        let fg_before = self.windows.iter().find(|w| w.is_foreground).map(|w| w.hwnd).unwrap_or(0);
        let mut diag = UiaResolutionDiagnostics {
            traversal_view: UIA_TRAVERSAL_VIEW.to_string(),
            dpi_awareness: UIA_DPI_AWARENESS.to_string(),
            ..Default::default()
        };
        let mut matching_indices = Vec::new();
        for (idx, c) in self.uia_controls.iter().enumerate() {
            if c.hwnd != target.hwnd { continue; }
            diag.total_descendants += 1;
            if !c.role.eq_ignore_ascii_case(selector.role.trim()) { continue; }
            diag.role_matches += 1;
            if c.is_offscreen { diag.offscreen_or_hr_skipped += 1; continue; }
            if c.is_password || is_password_like_control(&c.role, &c.name) {
                diag.password_or_hr_skipped += 1;
                continue;
            }
            if let Some(ref n) = selector.name {
                if !n.is_empty() && c.name != *n { continue; }
                if !n.is_empty() { diag.name_matches += 1; }
            }
            if let Some(ref id) = selector.automation_id {
                if !id.is_empty() && c.automation_id != *id { continue; }
                if !id.is_empty() { diag.automation_id_matches += 1; }
            }
            if let Some(ref b) = selector.expected_bounds_px {
                if c.bounds_px != *b { continue; }
                diag.bounds_matches += 1;
            }
            if let Some(ref exp_rt) = selector.expected_runtime_id {
                if !exp_rt.is_empty() && c.runtime_id.as_deref() != Some(exp_rt.as_slice()) {
                    continue;
                }
            }
            matching_indices.push(idx);
        }
        diag.final_matches = matching_indices.len();
        if matching_indices.is_empty() {
            return Err(format!("no matching visible non-password UIA control found in hwnd {} ({})", target.hwnd, diag.compact_summary()));
        }
        if matching_indices.len() > 1 {
            return Err(format!("ambiguous UIA selector matched {} controls in hwnd {}", matching_indices.len(), target.hwnd));
        }
        let idx = matching_indices[0];
        {
            let ctrl = &self.uia_controls[idx];
            if is_password_like_control(&ctrl.role, &ctrl.name) {
                return Err("refused uia_toggle on password-like control".to_string());
            }
            if !ctrl.is_enabled {
                return Err("target UIA control is disabled".to_string());
            }
            if !ctrl.supports_toggle {
                return Err("target UIA control does not support TogglePattern".to_string());
            }
        }
        pre_mutate_recheck()?;
        if preflight.is_enabled() {
            let activity = self.pre_mutate_activity_override.clone().unwrap_or_else(|| self.session_activity_status());
            if let Err(denial) = evaluate_non_interference_preflight(&activity, target.hwnd, preflight, "pre_mutation_recheck") {
                return Ok(UiaPreflightOutcome::Denied(denial));
            }
        }
        let ctrl = &mut self.uia_controls[idx];
        let before = ctrl.toggle_state.clone();
        let after = if ctrl.tri_state_toggle {
            match before.as_str() {
                "off" => "on",
                "on" => "indeterminate",
                _ => "off",
            }
        } else if before == "on" { "off" } else { "on" }.to_string();
        ctrl.toggle_state = after.clone();
        let info = UiaElementInfo {
            role: ctrl.role.clone(),
            name: ctrl.name.clone(),
            automation_id: ctrl.automation_id.clone(),
            bounds_px: ctrl.bounds_px,
        };
        self.events.push(MockEvent::UiaToggle { hwnd: target.hwnd, automation_id: info.automation_id.clone() });
        let fg_after = self.windows.iter().find(|w| w.is_foreground).map(|w| w.hwnd).unwrap_or(0);
        Ok(UiaPreflightOutcome::Executed((verified, was_fg, UiaToggleOutcome {
            element: info,
            state_changed: before != after,
            toggle_state_before: before,
            toggle_state_after: after,
            readback_scope: "same_com_element_immediate",
            independent_verification_required: true,
            foreground_before_hwnd: fg_before,
            foreground_after_hwnd: fg_after,
            foreground_changed: fg_before != fg_after,
            diagnostics: diag,
            elapsed_ms: 1,
        })))
    }

    fn uia_select(
        &mut self,
        target: &TargetWindowSpec,
        selector: &UiaControlSelector,
        _timeout_ms: u64,
        preflight: &NonInterferencePreflight,
        pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
    ) -> Result<UiaPreflightOutcome<(VerifiedTarget, bool, UiaSelectOutcome)>, String> {
        if self.locked_desktop {
            return Err("interactive desktop is unavailable, locked, or on a secure desktop".to_string());
        }
        let win = self
            .windows
            .iter()
            .find(|w| w.hwnd == target.hwnd)
            .ok_or_else(|| format!("target window hwnd {} does not exist", target.hwnd))?
            .clone();
        if !win.is_visible || win.is_minimized || !win.is_enabled || win.is_elevated {
            return Err(format!("target window hwnd {} is unavailable or elevated", target.hwnd));
        }
        if win.pid != target.expected_pid {
            return Err(format!(
                "target window hwnd {} pid mismatch: actual {}, expected {}",
                target.hwnd, win.pid, target.expected_pid
            ));
        }
        let was_fg = win.is_foreground;
        let verified = VerifiedTarget {
            hwnd: win.hwnd,
            pid: win.pid,
            class_name: win.class_name.clone(),
            title: win.title.clone(),
            bounds_px: win.bounds_px,
        };
        let fg_before = self.windows.iter().find(|w| w.is_foreground).map(|w| w.hwnd).unwrap_or(0);
        let mut diag = UiaResolutionDiagnostics {
            traversal_view: UIA_TRAVERSAL_VIEW.to_string(),
            dpi_awareness: UIA_DPI_AWARENESS.to_string(),
            ..Default::default()
        };
        let mut matching_indices = Vec::new();
        for (idx, c) in self.uia_controls.iter().enumerate() {
            if c.hwnd != target.hwnd { continue; }
            diag.total_descendants += 1;
            if !c.role.eq_ignore_ascii_case(selector.role.trim()) { continue; }
            diag.role_matches += 1;
            if c.is_offscreen { diag.offscreen_or_hr_skipped += 1; continue; }
            if c.is_password || is_password_like_control(&c.role, &c.name) {
                diag.password_or_hr_skipped += 1;
                continue;
            }
            if let Some(ref n) = selector.name {
                if !n.is_empty() && c.name != *n { continue; }
                if !n.is_empty() { diag.name_matches += 1; }
            }
            if let Some(ref id) = selector.automation_id {
                if !id.is_empty() && c.automation_id != *id { continue; }
                if !id.is_empty() { diag.automation_id_matches += 1; }
            }
            if let Some(ref b) = selector.expected_bounds_px {
                if c.bounds_px != *b { continue; }
                diag.bounds_matches += 1;
            }
            if let Some(ref exp_rt) = selector.expected_runtime_id {
                if !exp_rt.is_empty() && c.runtime_id.as_deref() != Some(exp_rt.as_slice()) {
                    continue;
                }
            }
            matching_indices.push(idx);
        }
        diag.final_matches = matching_indices.len();
        if matching_indices.is_empty() {
            return Err(format!("no matching visible non-password UIA control found in hwnd {} ({})", target.hwnd, diag.compact_summary()));
        }
        if matching_indices.len() > 1 {
            return Err(format!("ambiguous UIA selector matched {} controls in hwnd {}", matching_indices.len(), target.hwnd));
        }
        let idx = matching_indices[0];
        let group = {
            let ctrl = &self.uia_controls[idx];
            if is_password_like_control(&ctrl.role, &ctrl.name) {
                return Err("refused uia_select on password-like control".to_string());
            }
            if !ctrl.is_enabled {
                return Err("target UIA control is disabled".to_string());
            }
            if !ctrl.supports_selection_item {
                return Err("target UIA control does not support SelectionItemPattern".to_string());
            }
            ctrl.selection_group.clone()
        };
        pre_mutate_recheck()?;
        if preflight.is_enabled() {
            let activity = self.pre_mutate_activity_override.clone().unwrap_or_else(|| self.session_activity_status());
            if let Err(denial) = evaluate_non_interference_preflight(&activity, target.hwnd, preflight, "pre_mutation_recheck") {
                return Ok(UiaPreflightOutcome::Denied(denial));
            }
        }
        let before = self.uia_controls[idx].is_selected;
        if let Some(ref g) = group {
            for c in &mut self.uia_controls {
                if c.hwnd == target.hwnd && c.selection_group.as_deref() == Some(g.as_str()) {
                    c.is_selected = false;
                }
            }
        }
        self.uia_controls[idx].is_selected = true;
        let after = self.uia_controls[idx].is_selected;
        let info = UiaElementInfo {
            role: self.uia_controls[idx].role.clone(),
            name: self.uia_controls[idx].name.clone(),
            automation_id: self.uia_controls[idx].automation_id.clone(),
            bounds_px: self.uia_controls[idx].bounds_px,
        };
        self.events.push(MockEvent::UiaSelect { hwnd: target.hwnd, automation_id: info.automation_id.clone() });
        let fg_after = self.windows.iter().find(|w| w.is_foreground).map(|w| w.hwnd).unwrap_or(0);
        Ok(UiaPreflightOutcome::Executed((verified, was_fg, UiaSelectOutcome {
            element: info,
            is_selected_before: before,
            is_selected_after: after,
            state_changed: before != after,
            readback_scope: "same_com_element_immediate",
            independent_verification_required: true,
            foreground_before_hwnd: fg_before,
            foreground_after_hwnd: fg_after,
            foreground_changed: fg_before != fg_after,
            diagnostics: diag,
            elapsed_ms: 1,
        })))
    }

    fn observe_uia_control_value_fresh(
        &self,
        target: &TargetWindowSpec,
        selector: &UiaControlSelector,
        expected_value: &str,
        _opts: &UiaSetValueObserveOpts,
    ) -> UiaValueObservation {
        if !self.windows.iter().any(|w| w.hwnd == target.hwnd && w.pid == target.expected_pid) { let e = "mock target window/pid mismatch".to_string();
            return value_observation_error("error", expected_value, 1, e);
        }
        if let Some(sim) = self.simulate_value_observe_mode {
            return match sim {
                "timeout" => value_observation_error("timeout", expected_value, 1, "mock fresh value observation timed out".to_string()),
                "error" => value_observation_error("error", expected_value, 1, "mock fresh value observation error".to_string()),
                "mismatch" => build_value_observation("value_pattern", Some("stale-different-value"), false, None, None, expected_value, 1),
                "truncated" => build_value_observation(
                    "value_pattern",
                    None,
                    true,
                    Some(format!("value exceeded {} UTF-8 byte cap", MAX_OBSERVE_VALUE_UTF8_BYTES)),
                    Some(MAX_OBSERVE_VALUE_UTF8_BYTES),
                    expected_value,
                    1,
                ),
                _ => value_observation_error("error", expected_value, 1, format!("unknown mock observe mode: {sim}")),
            };
        }
        let matches: Vec<&MockUiaControl> = self
            .uia_controls
            .iter()
            .filter(|c| {
                c.hwnd == target.hwnd
                    && !c.is_offscreen
                    && !c.is_password
                    && c.role.eq_ignore_ascii_case(&selector.role)
                    && selector.name.as_deref().map(|n| c.name == n).unwrap_or(true)
                    && selector.automation_id.as_deref().map(|a| c.automation_id == a).unwrap_or(true)
                    && selector.expected_runtime_id.as_deref().map(|r| r.is_empty() || c.runtime_id.as_deref() == Some(r)).unwrap_or(true)
            })
            .collect();
        if matches.len() != 1 {
            return value_observation_error(
                "error",
                expected_value,
                1,
                format!("fresh value observation expected 1 matching control, found {}", matches.len()),
            );
        }
        let ctrl = matches[0];
        if is_password_like_control(&ctrl.role, &ctrl.name) {
            return value_observation_error("error", expected_value, 1, "refused value observation on password-like control".to_string());
        }
        if ctrl.value.len() > MAX_OBSERVE_VALUE_UTF8_BYTES {
            return build_value_observation(
                "value_pattern",
                None,
                true,
                Some(format!("value exceeded {} UTF-8 byte cap", MAX_OBSERVE_VALUE_UTF8_BYTES)),
                Some(MAX_OBSERVE_VALUE_UTF8_BYTES),
                expected_value,
                1,
            );
        }
        build_value_observation("value_pattern", Some(&ctrl.value), false, None, None, expected_value, 1)
    }

    fn observe_uia_window_summary_fresh(
        &self,
        target: &TargetWindowSpec,
        opts: &UiaInvokeObserveOpts,
    ) -> UiaWindowObservation {
        let filtered = opts.has_filters();
        if !self.windows.iter().any(|w| w.hwnd == target.hwnd && w.pid == target.expected_pid) { let e = "mock target window/pid mismatch".to_string();
            return window_observation_error("error", filtered, 1, e);
        }
        if let Some(sim) = self.simulate_window_observe_mode {
            return match sim {
                "timeout" => window_observation_error("timeout", filtered, 1, "mock fresh window observation timed out".to_string()),
                "error" => window_observation_error("error", filtered, 1, "mock fresh window observation error".to_string()),
                "partial" => UiaWindowObservation {
                    mode: "window_summary",
                    fresh_uia_session: true,
                    status: "partial",
                    filtered,
                    complete: false,
                    truncated_by_nodes: false,
                    truncated_by_chars: false,
                    timed_out: true,
                    visited_nodes: 1,
                    emitted_nodes: 1,
                    omitted_password_nodes: 0,
                    elapsed_ms: 1,
                    nodes: vec![UiaObservedNode {
                        role: "Button".to_string(),
                        name: Some("Send".to_string()),
                        value_preview: None,
                        is_enabled: true,
                    }],
                    error: None,
                },
                _ => window_observation_error("error", filtered, 1, format!("unknown mock observe mode: {sim}")),
            };
        }
        let name_needle = opts.name_contains.as_deref().map(|v| v.to_lowercase());
        let mut nodes = Vec::new();
        let mut visited_nodes = 0usize;
        let mut omitted_password_nodes = 0usize;
        let mut used_chars = 0usize;
        let mut truncated_by_nodes = false;
        let mut truncated_by_chars = false;
        for c in self.uia_controls.iter().filter(|c| c.hwnd == target.hwnd) {
            visited_nodes += 1;
            if c.is_offscreen { continue; }
            if c.is_password || is_password_like_control(&c.role, &c.name) {
                omitted_password_nodes += 1;
                continue;
            }
            if !role_matches_observe_filter(&c.role, opts) { continue; }
            if let Some(ref needle) = name_needle {
                if !c.name.to_lowercase().contains(needle) { continue; }
            }
            if nodes.len() >= opts.max_nodes {
                truncated_by_nodes = true;
                break;
            }
            let name_opt = if c.name.trim().is_empty() { None } else { Some(truncate_diag_label(c.name.trim(), 160)) };
            let val_opt = if c.value.trim().is_empty() { None } else { Some(truncate_diag_label(c.value.trim(), 160)) };
            if name_opt.is_none() && val_opt.is_none() { continue; }
            let add_chars = name_opt.as_deref().map(|v| v.chars().count()).unwrap_or(0)
                + val_opt.as_deref().map(|v| v.chars().count()).unwrap_or(0);
            if used_chars + add_chars > opts.max_chars && !nodes.is_empty() {
                truncated_by_chars = true;
                break;
            }
            used_chars += add_chars;
            nodes.push(UiaObservedNode {
                role: c.role.clone(),
                name: name_opt,
                value_preview: val_opt,
                is_enabled: c.is_enabled,
            });
        }
        let complete = !truncated_by_nodes && !truncated_by_chars;
        UiaWindowObservation {
            mode: "window_summary",
            fresh_uia_session: true,
            status: if complete { "ok" } else { "partial" },
            filtered,
            complete,
            truncated_by_nodes,
            truncated_by_chars,
            timed_out: false,
            visited_nodes,
            emitted_nodes: nodes.len(),
            omitted_password_nodes,
            elapsed_ms: 1,
            nodes,
            error: None,
        }
    }
}
