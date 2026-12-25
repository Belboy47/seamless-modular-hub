//! Bounded input validation, coordinate resolution, key allowlists,
//! and local operator consent / emergency stop-switch policy.
//!
//! Typed text is NEVER logged or echoed in error messages.

use serde::{Deserialize, Serialize};
use std::env;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

/// Hard per-operation bounds (non-overridable by remote callers).
pub const MAX_TEXT_CHARS: usize = 256;
pub const MAX_KEY_REPEAT: u32 = 10;
pub const MAX_CLICKS: u32 = 2;
pub const MAX_HOLD_MS: u64 = 500;
pub const MAX_DELAY_MS: u64 = 50;
pub const MAX_OP_DURATION_MS: u64 = 5_000;
pub const MAX_SCROLL_DELTA: i32 = 1_200;
pub const MAX_EVENTS_PER_OP: usize = 512;
pub const MAX_MODIFIERS: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RectPx {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TargetWindowSpec {
    pub hwnd: u64,
    pub expected_pid: u32,
    #[serde(default)]
    pub expected_title: Option<String>,
    #[serde(default)]
    pub expected_class: Option<String>,
    #[serde(default)]
    pub expected_bounds_px: Option<RectPx>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MouseButton {
    Left,
    Right,
    Middle,
}

impl MouseButton {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "left" => Ok(Self::Left),
            "right" => Ok(Self::Right),
            "middle" => Ok(Self::Middle),
            other => Err(format!(
                "unsupported mouse button '{other}' (expected 'left', 'right', or 'middle')"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModifierKey {
    Ctrl,
    Alt,
    Shift,
}

impl ModifierKey {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "ctrl" | "control" => Ok(Self::Ctrl),
            "alt" => Ok(Self::Alt),
            "shift" => Ok(Self::Shift),
            "win" | "meta" | "super" | "lwin" | "rwin" => Err(
                "system/Win modifier keys are blocked to prevent OS/shell/lock-screen escapes"
                    .to_string(),
            ),
            other => Err(format!(
                "unsupported modifier '{other}' (expected 'ctrl', 'alt', or 'shift')"
            )),
        }
    }

    pub fn vk_code(self) -> u16 {
        match self {
            Self::Ctrl => 0x11,  // VK_CONTROL
            Self::Alt => 0x12,   // VK_MENU
            Self::Shift => 0x10, // VK_SHIFT
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeySpec {
    pub vk: u16,
    pub canonical: &'static str,
}

pub fn parse_key(raw: &str) -> Result<KeySpec, String> {
    let lower = raw.trim().to_ascii_lowercase();
    let spec = match lower.as_str() {
        "enter" | "return" => KeySpec {
            vk: 0x0D,
            canonical: "enter",
        },
        "tab" => KeySpec {
            vk: 0x09,
            canonical: "tab",
        },
        "escape" | "esc" => KeySpec {
            vk: 0x1B,
            canonical: "escape",
        },
        "backspace" => KeySpec {
            vk: 0x08,
            canonical: "backspace",
        },
        "delete" | "del" => KeySpec {
            vk: 0x2E,
            canonical: "delete",
        },
        "space" => KeySpec {
            vk: 0x20,
            canonical: "space",
        },
        "up" | "arrowup" => KeySpec {
            vk: 0x26,
            canonical: "up",
        },
        "down" | "arrowdown" => KeySpec {
            vk: 0x28,
            canonical: "down",
        },
        "left" | "arrowleft" => KeySpec {
            vk: 0x25,
            canonical: "left",
        },
        "right" | "arrowright" => KeySpec {
            vk: 0x27,
            canonical: "right",
        },
        "home" => KeySpec {
            vk: 0x24,
            canonical: "home",
        },
        "end" => KeySpec {
            vk: 0x23,
            canonical: "end",
        },
        "pageup" => KeySpec {
            vk: 0x21,
            canonical: "pageup",
        },
        "pagedown" => KeySpec {
            vk: 0x22,
            canonical: "pagedown",
        },
        "f1" => KeySpec {
            vk: 0x70,
            canonical: "f1",
        },
        "f2" => KeySpec {
            vk: 0x71,
            canonical: "f2",
        },
        "f3" => KeySpec {
            vk: 0x72,
            canonical: "f3",
        },
        "f4" => KeySpec {
            vk: 0x73,
            canonical: "f4",
        },
        "f5" => KeySpec {
            vk: 0x74,
            canonical: "f5",
        },
        "f6" => KeySpec {
            vk: 0x75,
            canonical: "f6",
        },
        "f7" => KeySpec {
            vk: 0x76,
            canonical: "f7",
        },
        "f8" => KeySpec {
            vk: 0x77,
            canonical: "f8",
        },
        "f9" => KeySpec {
            vk: 0x78,
            canonical: "f9",
        },
        "f10" => KeySpec {
            vk: 0x79,
            canonical: "f10",
        },
        "f11" => KeySpec {
            vk: 0x7A,
            canonical: "f11",
        },
        "f12" => KeySpec {
            vk: 0x7B,
            canonical: "f12",
        },
        "win" | "lwin" | "rwin" | "meta" | "super" => {
            return Err("system/Win keys are blocked".to_string());
        }
        s if s.len() == 1 => {
            let b = s.as_bytes()[0];
            if b.is_ascii_lowercase() {
                KeySpec {
                    vk: b.to_ascii_uppercase() as u16,
                    canonical: "alpha",
                }
            } else if b.is_ascii_digit() {
                KeySpec {
                    vk: b as u16,
                    canonical: "digit",
                }
            } else {
                return Err(
                    "unsupported key name (use type_text for arbitrary Unicode characters)"
                        .to_string(),
                );
            }
        }
        _ => {
            return Err("unsupported key name (not in allowed interactive key set)".to_string());
        }
    };
    Ok(spec)
}

/// Rejects dangerous OS/session/window-switching shortcuts.
pub fn check_blocked_shortcut(key: KeySpec, modifiers: &[ModifierKey]) -> Result<(), String> {
    let has_ctrl = modifiers.contains(&ModifierKey::Ctrl);
    let has_alt = modifiers.contains(&ModifierKey::Alt);
    let has_shift = modifiers.contains(&ModifierKey::Shift);
    if has_ctrl && has_alt && key.canonical == "delete" {
        return Err("shortcut Ctrl+Alt+Delete is blocked".to_string());
    }
    if has_ctrl && has_shift && key.canonical == "escape" {
        return Err("shortcut Ctrl+Shift+Escape is blocked".to_string());
    }
    if has_alt && key.canonical == "tab" {
        return Err("shortcut Alt+Tab is blocked (focus switching is disallowed)".to_string());
    }
    if has_alt && key.canonical == "f4" {
        return Err("shortcut Alt+F4 is blocked".to_string());
    }
    if has_ctrl && key.canonical == "escape" {
        return Err("shortcut Ctrl+Escape is blocked".to_string());
    }
    Ok(())
}

/// Validates Unicode text without ever echoing raw text content in errors.
pub fn validate_unicode_text(text: &str) -> Result<Vec<char>, String> {
    if text.is_empty() {
        return Err("text must not be empty".to_string());
    }
    let chars: Vec<char> = text.chars().collect();
    if chars.len() > MAX_TEXT_CHARS {
        return Err(format!(
            "text length ({} chars) exceeds maximum allowed ({MAX_TEXT_CHARS} chars)",
            chars.len()
        ));
    }
    for &ch in &chars {
        if ch == '\0' {
            return Err("text must not contain NUL characters".to_string());
        }
        if ch.is_control() && ch != '\n' && ch != '\t' {
            return Err(
                "text contains disallowed control character (only printable Unicode, \\n, and \\t are permitted)"
                    .to_string(),
            );
        }
    }
    Ok(chars)
}

/// Resolves caller coordinates (`window_relative` default or `screen_physical`)
/// into absolute physical screen coordinates strictly inside the verified target window.
pub fn resolve_target_point(
    bounds: &RectPx,
    coordinate_mode: &str,
    x: i32,
    y: i32,
) -> Result<(i32, i32, i32, i32), String> {
    if bounds.width == 0 || bounds.height == 0 {
        return Err("target window has zero dimensions".to_string());
    }
    let w = i32::try_from(bounds.width).map_err(|_| "target window width overflow".to_string())?;
    let h =
        i32::try_from(bounds.height).map_err(|_| "target window height overflow".to_string())?;
    let (rel_x, rel_y, abs_x, abs_y) = match coordinate_mode {
        "window_relative" => {
            if x < 0 || y < 0 || x >= w || y >= h {
                return Err(format!(
                    "window-relative coordinate ({x}, {y}) is outside target window bounds ({w}x{h})"
                ));
            }
            let ax = bounds
                .x
                .checked_add(x)
                .ok_or_else(|| "screen x coordinate overflow".to_string())?;
            let ay = bounds
                .y
                .checked_add(y)
                .ok_or_else(|| "screen y coordinate overflow".to_string())?;
            (x, y, ax, ay)
        }
        "screen_physical" => {
            let rx = x
                .checked_sub(bounds.x)
                .ok_or_else(|| "relative x coordinate overflow".to_string())?;
            let ry = y
                .checked_sub(bounds.y)
                .ok_or_else(|| "relative y coordinate overflow".to_string())?;
            if rx < 0 || ry < 0 || rx >= w || ry >= h {
                return Err(format!(
                    "screen-physical coordinate ({x}, {y}) is outside target window bounds (x={}, y={}, {}x{})",
                    bounds.x, bounds.y, w, h
                ));
            }
            (rx, ry, x, y)
        }
        other => {
            return Err(format!(
                "invalid coordinate_mode '{other}' (expected 'window_relative' or 'screen_physical')"
            ));
        }
    };
    Ok((abs_x, abs_y, rel_x, rel_y))
}

#[derive(Debug, Clone, Serialize)]
pub struct LocalOperatorSession {
    pub consent_granted: bool,
    pub stop_engaged: bool,
    pub stop_file_path: Option<String>,
    pub expires_at: Option<u64>,
    pub allowed_hwnd: Option<u64>,
    pub allowed_pid: Option<u32>,
    pub native_execution_allowed: bool,
}

impl LocalOperatorSession {
    /// Reads operator-controlled local environment and stop-switch file.
    /// Remote agents cannot set or override these controls via plugin RPC.
    pub fn from_env() -> Self {
        let consent_granted = env::var("SMH_GUI_INPUT_CONSENT").as_deref() == Ok("1");
        let stop_env = env::var("SMH_GUI_INPUT_STOP").as_deref() == Ok("1");
        let stop_file_path = env::var("SMH_GUI_INPUT_STOP_FILE")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let stop_file_present = stop_file_path
            .as_ref()
            .map(|p| PathBuf::from(p).exists())
            .unwrap_or(false);
        let expires_at = env::var("SMH_GUI_INPUT_EXPIRES_AT")
            .ok()
            .and_then(|v| v.parse::<u64>().ok());
        let allowed_hwnd = env::var("SMH_GUI_INPUT_ALLOWED_HWND")
            .ok()
            .and_then(|v| v.parse::<u64>().ok());
        let allowed_pid = env::var("SMH_GUI_INPUT_ALLOWED_PID")
            .ok()
            .and_then(|v| v.parse::<u32>().ok());
        let native_execution_allowed = env::var("SMH_GUI_INPUT_ALLOW_NATIVE").as_deref() == Ok("1");
        Self {
            consent_granted,
            stop_engaged: stop_env || stop_file_present,
            stop_file_path,
            expires_at,
            allowed_hwnd,
            allowed_pid,
            native_execution_allowed,
        }
    }

    pub fn check_authorized_for_target(&self, target: &TargetWindowSpec) -> Result<(), String> {
        if self.stop_engaged {
            return Err("input session stopped by local operator emergency stop".to_string());
        }
        if !self.consent_granted {
            return Err(
                "local operator consent is not active (set SMH_GUI_INPUT_CONSENT=1 on local device)"
                    .to_string(),
            );
        }
        if let Some(exp) = self.expires_at {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            if now >= exp {
                return Err("local operator input session has expired".to_string());
            }
        }
        if let Some(allowed) = self.allowed_hwnd {
            if target.hwnd != allowed {
                return Err(format!(
                    "target hwnd {} is not permitted by local operator window fence (allowed_hwnd={allowed})",
                    target.hwnd
                ));
            }
        }
        if let Some(allowed_pid) = self.allowed_pid {
            if target.expected_pid != allowed_pid {
                return Err(format!(
                    "target pid {} is not permitted by local operator process fence (allowed_pid={allowed_pid})",
                    target.expected_pid
                ));
            }
        }
        Ok(())
    }
}
