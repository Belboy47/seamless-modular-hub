//! Deterministic synthetic input backend for unit and E2E testing.
//! Never injects real mouse/keyboard events or touches real Windows desktops.
//! Never logs or returns raw typed Unicode text.

use crate::backend::{InputBackend, VerifiedTarget};
use crate::policy::{MouseButton, RectPx, TargetWindowSpec};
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MockEvent {
    MouseMove(i32, i32),
    MouseButton { button: MouseButton, down: bool },
    MouseScroll(i32, i32),
    Key { vk: u16, down: bool },
    Unicode { down: bool }, // intentionally omits raw char to prevent text logging
    ClipboardSet { utf8_bytes: usize, utf16_units: usize }, // intentionally omits raw text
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
    pub clipboard_text: Option<String>,
    pub clipboard_error: Option<String>,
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
            clipboard_text: None,
            clipboard_error: None,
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
    ) -> Result<VerifiedTarget, String> {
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
        Ok(VerifiedTarget {
            hwnd: focused.hwnd,
            pid: focused.pid,
            title: focused.title.clone(),
            class_name: focused.class_name.clone(),
            bounds_px: focused.bounds_px,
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
}
