//! Input backend abstraction and guaranteed hold-release tracker.

use crate::policy::{MouseButton, RectPx, TargetWindowSpec};
use crate::uia::{UiaControlSelector, UiaInvokeObserveOpts, UiaInvokeOutcome, UiaSelectOutcome, UiaSetValueObserveOpts, UiaSetValueOutcome, UiaExpandCollapseOutcome, UiaRealizeItemOutcome, UiaScrollIntoViewOutcome, UiaScrollOutcome, UiaSetRangeValueOutcome, UiaToggleOutcome, UiaValueObservation, UiaWindowObservation};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct VerifiedTarget {
    pub hwnd: u64,
    pub pid: u32,
    pub title: String,
    pub class_name: String,
    pub bounds_px: RectPx,
}

#[derive(Debug, Clone, Serialize)]
pub struct FocusOutcome {
    pub target: VerifiedTarget,
    pub foreground_before_hwnd: u64,
    pub foreground_after_hwnd: u64,
    pub set_foreground_returned: bool,
    pub foreground_verified: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveHold {
    MouseButton(MouseButton),
    VirtualKey(u16),
}

/// Tracks every currently pressed mouse button, virtual key, or Unicode keystroke
/// so any mid-operation failure, focus loss, or operator stop deterministically
/// emits release events in reverse order.
#[derive(Default)]
pub struct HoldTracker {
    held: Vec<ActiveHold>,
}

impl HoldTracker {
    pub fn new() -> Self {
        Self { held: Vec::new() }
    }

    pub fn push(&mut self, hold: ActiveHold) {
        self.held.push(hold);
    }

    pub fn remove_last(&mut self, hold: ActiveHold) {
        if let Some(pos) = self.held.iter().rposition(|h| *h == hold) {
            self.held.remove(pos);
        }
    }

    #[cfg(test)]
    pub fn held_count(&self) -> usize {
        self.held.len()
    }

    /// Releases all currently held buttons/keys in reverse order (LIFO).
    /// Returns the number of release events attempted.
    pub fn release_all(&mut self, backend: &mut dyn InputBackend) -> usize {
        let mut released = 0;
        while let Some(hold) = self.held.pop() {
            let _ = match hold {
                ActiveHold::MouseButton(btn) => backend.send_mouse_button(btn, false),
                ActiveHold::VirtualKey(vk) => backend.send_key(vk, false),
            };
            released += 1;
        }
        released
    }
}


/// Maximum caller-requested `min_session_idle_ms` for non-interference preflight (10 minutes).
pub const MAX_PREFLIGHT_IDLE_MS: u64 = 600_000;

/// Half of the 32-bit `GetTickCount()` range (`0x7FFF_FFFF` ms, ~24.855 days).
/// Any wrapping difference above this threshold is ambiguous between a >24.855-day idle
/// and a non-monotonic/future `LASTINPUTINFO::dwTime` (e.g., raw-input/desktop thread gap
/// or `SendInput` custom tick), so we conservatively return `None` (unknown).
pub const MAX_UNAMBIGUOUS_TICK_IDLE_MS: u32 = i32::MAX as u32;

/// Computes elapsed idle milliseconds from 32-bit wrapping `GetTickCount()` and `LASTINPUTINFO::dwTime`.
/// Uses wrapping subtraction across the 49.7-day rollover (`u32::MAX -> 0`), but conservatively
/// returns `None` whenever the wrapping delta exceeds `MAX_UNAMBIGUOUS_TICK_IDLE_MS` (`>= 0x8000_0000`)
/// so a future/non-monotonic or injected tick can never be mistaken for a huge idle duration.
pub fn compute_wrapping_tick_idle_ms(now_tick: u32, last_input_tick: u32) -> Option<u64> {
    let delta = now_tick.wrapping_sub(last_input_tick);
    if delta > MAX_UNAMBIGUOUS_TICK_IDLE_MS {
        None
    } else {
        Some(delta as u64)
    }
}

/// Read-only foreground and session idle status.
/// IMPORTANT: `GetLastInputInfo` is session-wide, includes injected (`SendInput`) input,
/// uses 32-bit wrapping ticks, and is a non-atomic hint (not physical-only or atomic).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SessionActivityStatus {
    pub foreground_hwnd: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub foreground_pid: Option<u32>,
    pub session_idle_ms: Option<u64>,
    pub idle_source: &'static str,
    pub idle_includes_injected_input: bool,
    pub idle_non_atomic_hint: bool,
}

/// Optional caller-selected non-interference preflight for UIA actions.
/// Defaults to both disabled (`require_target_foreground = false`, `min_session_idle_ms = None`)
/// so existing behavior is unchanged unless opted in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NonInterferencePreflight {
    pub require_target_foreground: bool,
    pub min_session_idle_ms: Option<u64>,
}

impl NonInterferencePreflight {
    pub fn is_enabled(&self) -> bool {
        self.require_target_foreground || self.min_session_idle_ms.is_some()
    }
}

/// Structured denial returned when caller-selected non-interference preflight fails
/// before UIA traversal or immediately before mutation.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct NonInterferenceDenial {
    pub reason: &'static str,
    pub stage: &'static str,
    pub target_hwnd: u64,
    pub require_target_foreground: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_session_idle_ms: Option<u64>,
    pub foreground_hwnd: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub foreground_pid: Option<u32>,
    pub session_idle_ms: Option<u64>,
    pub idle_source: &'static str,
    pub idle_includes_injected_input: bool,
    pub idle_non_atomic_hint: bool,
}

pub fn evaluate_non_interference_preflight(
    status: &SessionActivityStatus,
    target_hwnd: u64,
    preflight: &NonInterferencePreflight,
    stage: &'static str,
) -> Result<(), NonInterferenceDenial> {
    if preflight.require_target_foreground && status.foreground_hwnd != target_hwnd {
        return Err(NonInterferenceDenial {
            reason: "target_not_foreground",
            stage,
            target_hwnd,
            require_target_foreground: preflight.require_target_foreground,
            min_session_idle_ms: preflight.min_session_idle_ms,
            foreground_hwnd: status.foreground_hwnd,
            foreground_pid: status.foreground_pid,
            session_idle_ms: status.session_idle_ms,
            idle_source: status.idle_source,
            idle_includes_injected_input: status.idle_includes_injected_input,
            idle_non_atomic_hint: status.idle_non_atomic_hint,
        });
    }
    if let Some(min_ms) = preflight.min_session_idle_ms {
        match status.session_idle_ms {
            None => {
                return Err(NonInterferenceDenial {
                    reason: "session_idle_unavailable",
                    stage,
                    target_hwnd,
                    require_target_foreground: preflight.require_target_foreground,
                    min_session_idle_ms: preflight.min_session_idle_ms,
                    foreground_hwnd: status.foreground_hwnd,
                    foreground_pid: status.foreground_pid,
                    session_idle_ms: None,
                    idle_source: status.idle_source,
                    idle_includes_injected_input: status.idle_includes_injected_input,
                    idle_non_atomic_hint: status.idle_non_atomic_hint,
                });
            }
            Some(idle_ms) if idle_ms < min_ms => {
                return Err(NonInterferenceDenial {
                    reason: "session_idle_below_minimum",
                    stage,
                    target_hwnd,
                    require_target_foreground: preflight.require_target_foreground,
                    min_session_idle_ms: preflight.min_session_idle_ms,
                    foreground_hwnd: status.foreground_hwnd,
                    foreground_pid: status.foreground_pid,
                    session_idle_ms: Some(idle_ms),
                    idle_source: status.idle_source,
                    idle_includes_injected_input: status.idle_includes_injected_input,
                    idle_non_atomic_hint: status.idle_non_atomic_hint,
                });
            }
            Some(_) => {}
        }
    }
    Ok(())
}


#[derive(Debug, Clone)]
pub enum UiaPreflightOutcome<T> {
    Executed(T),
    Denied(NonInterferenceDenial),
}

pub trait InputBackend {
    fn backend_kind(&self) -> &'static str;
    fn is_mock(&self) -> bool;
    fn is_native_gated(&self) -> bool;
    fn virtual_desktop_bounds(&self) -> Result<RectPx, String>;
    fn session_activity_status(&self) -> SessionActivityStatus;
    fn verify_desktop_session(&self) -> Result<(), String>;
    fn verify_desktop_pointer_point(
        &self,
        expected_abs_x: i32,
        expected_abs_y: i32,
    ) -> Result<(), String>;
    fn verify_desktop_foreground(&self) -> Result<Option<VerifiedTarget>, String>;
    fn focus_window(
        &mut self,
        hwnd: u64,
        expected_pid: Option<u32>,
        restore_if_minimized: bool,
    ) -> Result<FocusOutcome, String>;
    fn verify_session_and_target(
        &self,
        target: &TargetWindowSpec,
    ) -> Result<VerifiedTarget, String>;
    /// Immediately before pointer click/scroll dispatch, verifies fresh target geometry,
    /// actual cursor position, and that the hit window under the cursor belongs to the
    /// pinned target window (or a permitted child of the same process).
    fn verify_pointer_recipient(
        &self,
        target: &TargetWindowSpec,
        expected_abs_x: i32,
        expected_abs_y: i32,
        expected_bounds: &RectPx,
    ) -> Result<(), String>;
    fn send_mouse_move(&mut self, abs_x: i32, abs_y: i32) -> Result<(), String>;
    fn send_mouse_button(&mut self, button: MouseButton, down: bool) -> Result<(), String>;
    fn send_mouse_scroll(&mut self, delta_x: i32, delta_y: i32) -> Result<(), String>;
    fn send_key(&mut self, vk: u16, down: bool) -> Result<(), String>;
    /// Atomically dispatches the full UTF-16 down+up sequence for one Unicode scalar value
    /// in a single backend call, returning the exact number of dispatched input events.
    fn send_unicode_char_tap(&mut self, ch: char) -> Result<usize, String>;
    /// Writes exact UTF-8 text to the Windows clipboard as `CF_UNICODETEXT` (UTF-16).
    fn set_clipboard_text(&mut self, text: &str) -> Result<(), String>;
    /// Reads exact UTF-8 text from the Windows clipboard (`CF_UNICODETEXT`), or `Ok(None)`
    /// when no Unicode text format is currently present.
    fn get_clipboard_text(&self) -> Result<Option<String>, String>;
    /// Control-directed UIA ValuePattern.SetValue with independent post-write readback.
    /// Returns `(verified_window, was_foreground, outcome)`. Never auto-focuses or retries.
    fn uia_set_value(
        &mut self,
        target: &TargetWindowSpec,
        selector: &UiaControlSelector,
        value: &str,
        timeout_ms: u64,
        preflight: &NonInterferencePreflight,
        pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
    ) -> Result<UiaPreflightOutcome<(VerifiedTarget, bool, UiaSetValueOutcome)>, String>;
    /// Control-directed UIA InvokePattern.Invoke on an explicit enabled control.
    /// Returns `(verified_window, was_foreground, outcome)`. Never auto-focuses or retries.
    fn uia_invoke(
        &mut self,
        target: &TargetWindowSpec,
        selector: &UiaControlSelector,
        timeout_ms: u64,
        preflight: &NonInterferencePreflight,
        pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
    ) -> Result<UiaPreflightOutcome<(VerifiedTarget, bool, UiaInvokeOutcome)>, String>;
    fn uia_toggle(
        &mut self,
        target: &TargetWindowSpec,
        selector: &UiaControlSelector,
        timeout_ms: u64,
        preflight: &NonInterferencePreflight,
        pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
    ) -> Result<UiaPreflightOutcome<(VerifiedTarget, bool, UiaToggleOutcome)>, String>;
    fn uia_select(
        &mut self,
        target: &TargetWindowSpec,
        selector: &UiaControlSelector,
        timeout_ms: u64,
        preflight: &NonInterferencePreflight,
        pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
    ) -> Result<UiaPreflightOutcome<(VerifiedTarget, bool, UiaSelectOutcome)>, String>;
    fn uia_expand_collapse(
        &mut self,
        target: &TargetWindowSpec,
        selector: &UiaControlSelector,
        action: &str,
        timeout_ms: u64,
        preflight: &NonInterferencePreflight,
        pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
    ) -> Result<UiaPreflightOutcome<(VerifiedTarget, bool, UiaExpandCollapseOutcome)>, String>;
    #[allow(clippy::too_many_arguments)]
    fn uia_scroll(
        &mut self,
        target: &TargetWindowSpec,
        selector: &UiaControlSelector,
        horizontal: smh_windows_uia_patterns::ScrollAmount,
        vertical: smh_windows_uia_patterns::ScrollAmount,
        timeout_ms: u64,
        preflight: &NonInterferencePreflight,
        pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
    ) -> Result<UiaPreflightOutcome<(VerifiedTarget, bool, UiaScrollOutcome)>, String>;
    fn uia_scroll_into_view(
        &mut self,
        target: &TargetWindowSpec,
        selector: &UiaControlSelector,
        timeout_ms: u64,
        preflight: &NonInterferencePreflight,
        pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
    ) -> Result<UiaPreflightOutcome<(VerifiedTarget, bool, UiaScrollIntoViewOutcome)>, String>;
    fn uia_set_range_value(
        &mut self,
        target: &TargetWindowSpec,
        selector: &UiaControlSelector,
        value: f64,
        timeout_ms: u64,
        preflight: &NonInterferencePreflight,
        pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
    ) -> Result<UiaPreflightOutcome<(VerifiedTarget, bool, UiaSetRangeValueOutcome)>, String>;
    fn uia_realize_item(
        &mut self,
        target: &TargetWindowSpec,
        container_selector: &UiaControlSelector,
        item_selector: &UiaControlSelector,
        timeout_ms: u64,
        preflight: &NonInterferencePreflight,
        pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
    ) -> Result<UiaPreflightOutcome<(VerifiedTarget, bool, UiaRealizeItemOutcome)>, String>;    fn observe_uia_control_value_fresh(
        &self,
        target: &TargetWindowSpec,
        selector: &UiaControlSelector,
        expected_value: &str,
        opts: &UiaSetValueObserveOpts,
    ) -> UiaValueObservation;
    fn observe_uia_window_summary_fresh(
        &self,
        target: &TargetWindowSpec,
        opts: &UiaInvokeObserveOpts,
    ) -> UiaWindowObservation;
}
