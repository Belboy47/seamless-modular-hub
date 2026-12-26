//! Input backend abstraction and guaranteed hold-release tracker.

use crate::policy::{MouseButton, RectPx, TargetWindowSpec};
use crate::uia::{UiaControlSelector, UiaInvokeOutcome, UiaSetValueOutcome};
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

pub trait InputBackend {
    fn backend_kind(&self) -> &'static str;
    fn is_mock(&self) -> bool;
    fn is_native_gated(&self) -> bool;
    fn virtual_desktop_bounds(&self) -> Result<RectPx, String>;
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
        pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
    ) -> Result<(VerifiedTarget, bool, UiaSetValueOutcome), String>;
    /// Control-directed UIA InvokePattern.Invoke on an explicit enabled control.
    /// Returns `(verified_window, was_foreground, outcome)`. Never auto-focuses or retries.
    fn uia_invoke(
        &mut self,
        target: &TargetWindowSpec,
        selector: &UiaControlSelector,
        timeout_ms: u64,
        pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
    ) -> Result<(VerifiedTarget, bool, UiaInvokeOutcome), String>;
}
