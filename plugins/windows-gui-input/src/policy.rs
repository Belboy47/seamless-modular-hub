//! Bounded input validation, coordinate resolution, key allowlists,
//! and local operator consent / emergency stop-switch policy.
//!
//! Typed text is NEVER logged or echoed in error messages.

use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Hard per-operation bounds (non-overridable by remote callers).
pub const MAX_TEXT_CHARS: usize = 256;
pub const MAX_KEY_REPEAT: u32 = 10;
pub const MAX_CLICKS: u32 = 2;
pub const MAX_HOLD_MS: u64 = 500;
pub const MAX_DELAY_MS: u64 = 50;
/// Safe default and minimum inter-character pacing (ms) for native Win32 `type_text`
/// to prevent zero-delay `KEYEVENTF_UNICODE` / `VK_PACKET` queue coalescing in modern
/// editors such as Windows 11 Notepad.
pub const DEFAULT_NATIVE_TYPE_DELAY_MS: u64 = 12;
pub const MIN_NATIVE_TYPE_DELAY_MS: u64 = 8;
pub const MAX_OP_DURATION_MS: u64 = 5_000;
pub const MAX_SCROLL_DELTA: i32 = 1_200;
pub const MAX_EVENTS_PER_OP: usize = 512;
pub const MAX_DRAG_POINTS: usize = 128;
pub const MAX_DRAG_STEPS: usize = 64;
pub const DEFAULT_NATIVE_DRAG_STEP_DELAY_MS: u64 = 4;
pub const MAX_MODIFIERS: usize = 3;
/// Maximum allowed future expiry window (seconds) for an operator-supervised native session.
pub const MAX_NATIVE_SESSION_SECS: u64 = 1_800;
/// Maximum UTF-8 byte length for explicit clipboard text operations (fits safely
/// inside SMH's 64 KiB client/hub RPC frame with JSON escaping and envelope).
pub const MAX_CLIPBOARD_BYTES: usize = 32_768;
/// Maximum JSON-encoded string length for `get_clipboard_text` responses so even
/// heavily escaped control-character payloads cannot exceed the 64 KiB RPC frame.
pub const MAX_CLIPBOARD_JSON_BYTES: usize = 48_000;
/// Hard bounds for bounded explicit target-fenced mechanical input batches.
pub const MAX_BATCH_STEPS: usize = 6;
pub const MAX_BATCH_STEP_DELAY_MS: u64 = 200;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionScope {
    Window,
    Desktop,
}

impl SessionScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Window => "window",
            Self::Desktop => "desktop",
        }
    }
}

/// Rejects dangerous OS/session shortcuts.
/// In `Window` scope, `Alt+Tab` and `Alt+F4` are also blocked to prevent escaping the pinned window;
/// in explicit `Desktop` scope, ordinary window switching (`Alt+Tab`) and closing (`Alt+F4`) are allowed
/// while SAS / Task Manager / Start / Win-key escapes remain blocked.
pub fn check_blocked_shortcut(
    key: KeySpec,
    modifiers: &[ModifierKey],
    scope: SessionScope,
) -> Result<(), String> {
    let has_ctrl = modifiers.contains(&ModifierKey::Ctrl);
    let has_alt = modifiers.contains(&ModifierKey::Alt);
    let has_shift = modifiers.contains(&ModifierKey::Shift);
    if has_ctrl && has_alt && key.canonical == "delete" {
        return Err("shortcut Ctrl+Alt+Delete is blocked".to_string());
    }
    if has_ctrl && has_shift && key.canonical == "escape" {
        return Err("shortcut Ctrl+Shift+Escape is blocked".to_string());
    }
    if scope == SessionScope::Window {
        if has_alt && key.canonical == "tab" {
            return Err("shortcut Alt+Tab is blocked (focus switching is disallowed)".to_string());
        }
        if has_alt && key.canonical == "f4" {
            return Err("shortcut Alt+F4 is blocked".to_string());
        }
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

/// Resolves effective inter-character pacing for `type_text`.
/// Native Win32 sessions enforce a bounded minimum floor (`MIN_NATIVE_TYPE_DELAY_MS`)
/// and default to `DEFAULT_NATIVE_TYPE_DELAY_MS` so zero-delay bursts cannot overwhelm
/// target message queues; mock sessions preserve explicit/zero delay for deterministic tests.
pub fn resolve_type_text_delay_ms(requested: Option<u64>, is_mock: bool) -> Result<u64, String> {
    if let Some(ms) = requested {
        if ms > MAX_DELAY_MS {
            return Err(format!("delay_ms must be <= {MAX_DELAY_MS}"));
        }
        return Ok(if is_mock {
            ms
        } else {
            ms.max(MIN_NATIVE_TYPE_DELAY_MS)
        });
    }
    Ok(if is_mock {
        0
    } else {
        DEFAULT_NATIVE_TYPE_DELAY_MS
    })
}

/// Encodes one Unicode scalar value into an atomic UTF-16 `(code_unit, down)` tap sequence
/// in exact Win32 `KEYEVENTF_UNICODE` order (2 events for BMP, 4 events for surrogate pairs).
pub fn unicode_tap_utf16_sequence(ch: char) -> Vec<(u16, bool)> {
    let mut utf16 = [0u16; 2];
    let units = ch.encode_utf16(&mut utf16);
    let mut seq = Vec::with_capacity(units.len() * 2);
    for &u in units.iter() {
        seq.push((u, true));
        seq.push((u, false));
    }
    seq
}

/// Computes the exact unmatched held UTF-16 code units (in LIFO release order) from
/// a `unicode_tap_utf16_sequence` prefix of length `inserted` reported by `SendInput`.
pub fn unmatched_unicode_downs_for_prefix(seq: &[(u16, bool)], inserted: usize) -> Vec<u16> {
    let mut held: Vec<u16> = Vec::new();
    let prefix_len = inserted.min(seq.len());
    for &(unit, down) in &seq[..prefix_len] {
        if down {
            held.push(unit);
        } else if let Some(pos) = held.iter().rposition(|&u| u == unit) {
            held.remove(pos);
        }
    }
    held.reverse();
    held
}

/// Dispatches a Unicode tap sequence via `send_batch` (which returns the exact number of
/// inserted events). If `SendInput` performs a zero or partial insertion, issues a single
/// bounded best-effort KEYUP-only release for any unmatched prefix down(s) without ever
/// retrying keydowns or exposing raw text/code units in errors.
pub fn dispatch_unicode_tap_with_release<F>(
    seq: &[(u16, bool)],
    mut send_batch: F,
) -> Result<usize, String>
where
    F: FnMut(&[(u16, bool)]) -> usize,
{
    if seq.is_empty() {
        return Ok(0);
    }
    let expected = seq.len();
    let sent = send_batch(seq);
    if sent == expected {
        return Ok(sent);
    }
    let unmatched = unmatched_unicode_downs_for_prefix(seq, sent);
    let release_attempted = unmatched.len();
    let release_sent = if release_attempted > 0 {
        let release_seq: Vec<(u16, bool)> = unmatched.into_iter().map(|u| (u, false)).collect();
        send_batch(&release_seq).min(release_attempted)
    } else {
        0
    };
    Err(format!(
        "Win32 SendInput failed or partially inserted Unicode input (inserted {sent}/{expected}; release_attempted={release_attempted}; release_sent={release_sent})"
    ))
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

/// Resolves physical screen coordinates inside the virtual desktop bounds (supporting
/// multi-monitor negative origins) when operating in explicit `Desktop` scope without a pinned target.
pub fn resolve_desktop_point(
    virtual_bounds: &RectPx,
    coordinate_mode: &str,
    x: i32,
    y: i32,
) -> Result<(i32, i32), String> {
    if coordinate_mode != "screen_physical" {
        return Err(format!(
            "desktop-wide pointer operations without 'target' require coordinate_mode='screen_physical' (got '{coordinate_mode}')"
        ));
    }
    if virtual_bounds.width == 0 || virtual_bounds.height == 0 {
        return Err("virtual desktop has zero dimensions".to_string());
    }
    let min_x = virtual_bounds.x as i64;
    let min_y = virtual_bounds.y as i64;
    let max_x = min_x + virtual_bounds.width as i64;
    let max_y = min_y + virtual_bounds.height as i64;
    let px = x as i64;
    let py = y as i64;
    if px < min_x || px >= max_x || py < min_y || py >= max_y {
        return Err(format!(
            "screen-physical coordinate ({x}, {y}) is outside virtual desktop bounds (x={}, y={}, {}x{})",
            virtual_bounds.x, virtual_bounds.y, virtual_bounds.width, virtual_bounds.height
        ));
    }
    Ok((x, y))
}

/// Resolves effective per-step pacing for `mouse_drag`.
pub fn resolve_drag_step_delay_ms(requested: Option<u64>, is_mock: bool) -> Result<u64, String> {
    if let Some(ms) = requested {
        if ms > MAX_DELAY_MS {
            return Err(format!("step_delay_ms must be <= {MAX_DELAY_MS}"));
        }
        return Ok(ms);
    }
    Ok(if is_mock {
        0
    } else {
        DEFAULT_NATIVE_DRAG_STEP_DELAY_MS
    })
}

/// Interpolates a two-point drag into `steps + 1` points (inclusive of start and end).
pub fn interpolate_drag_points(
    from_x: i32,
    from_y: i32,
    to_x: i32,
    to_y: i32,
    steps: usize,
) -> Result<Vec<(i32, i32)>, String> {
    if steps == 0 || steps > MAX_DRAG_STEPS {
        return Err(format!("steps must be between 1 and {MAX_DRAG_STEPS}"));
    }
    let mut pts = Vec::with_capacity(steps + 1);
    let dx = (to_x as i64) - (from_x as i64);
    let dy = (to_y as i64) - (from_y as i64);
    for i in 0..=steps {
        let px = (from_x as i64) + (dx * (i as i64)) / (steps as i64);
        let py = (from_y as i64) + (dy * (i as i64)) / (steps as i64);
        pts.push((px as i32, py as i32));
    }
    Ok(pts)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClipboardTextMetrics {
    pub utf8_bytes: usize,
    pub utf16_units: usize,
    pub chars_count: usize,
    pub line_count: usize,
}

/// Validates bounded exact UTF-8 text for Windows `CF_UNICODETEXT` clipboard operations.
/// Never logs or echoes the text content in error messages.
pub fn validate_clipboard_text(text: &str) -> Result<ClipboardTextMetrics, String> {
    if text.len() > MAX_CLIPBOARD_BYTES {
        return Err(format!(
            "clipboard text exceeds maximum size ({MAX_CLIPBOARD_BYTES} UTF-8 bytes)"
        ));
    }
    if text.contains('\0') {
        return Err("clipboard text must not contain NUL characters".to_string());
    }
    let utf16_units = text.encode_utf16().count();
    let chars_count = text.chars().count();
    let line_count = if text.is_empty() {
        0
    } else {
        text.split('\n').count()
    };
    Ok(ClipboardTextMetrics {
        utf8_bytes: text.len(),
        utf16_units,
        chars_count,
        line_count,
    })
}

/// Encodes validated UTF-8 text into a NUL-terminated UTF-16 buffer for Win32 `CF_UNICODETEXT`.
pub fn encode_clipboard_utf16_nul(text: &str) -> Result<Vec<u16>, String> {
    let metrics = validate_clipboard_text(text)?;
    let mut out = Vec::with_capacity(metrics.utf16_units + 1);
    out.extend(text.encode_utf16());
    out.push(0);
    Ok(out)
}

/// Decodes a Win32 `CF_UNICODETEXT` UTF-16 buffer (stopping at the first NUL terminator)
/// into exact UTF-8 and enforces both byte and JSON-frame bounds without echoing content.
pub fn decode_clipboard_utf16_nul(units: &[u16]) -> Result<String, String> {
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    let text = String::from_utf16(&units[..end])
        .map_err(|_| "clipboard CF_UNICODETEXT contains invalid UTF-16 surrogate data".to_string())?;
    validate_clipboard_text(&text)?;
    let json_len = serde_json::to_string(&text)
        .map_err(|_| "failed to measure clipboard text JSON size".to_string())?
        .len();
    if json_len > MAX_CLIPBOARD_JSON_BYTES {
        return Err(format!(
            "clipboard text JSON representation exceeds maximum RPC-safe size ({MAX_CLIPBOARD_JSON_BYTES} bytes)"
        ));
    }
    Ok(text)
}

/// Validates signed scroll deltas using safe range checks (never `.abs()`, avoiding `i64::MIN` overflow).
pub fn validate_scroll_deltas(delta_x: i64, delta_y: i64) -> Result<(i32, i32), String> {
    if delta_x == 0 && delta_y == 0 {
        return Err("mouse_scroll requires non-zero delta_x or delta_y".to_string());
    }
    let min_delta = -(MAX_SCROLL_DELTA as i64);
    let max_delta = MAX_SCROLL_DELTA as i64;
    if !(min_delta..=max_delta).contains(&delta_x) || !(min_delta..=max_delta).contains(&delta_y) {
        return Err(format!("scroll delta must be within +/-{MAX_SCROLL_DELTA}"));
    }
    Ok((delta_x as i32, delta_y as i32))
}

#[derive(Debug, Clone, Serialize)]
pub struct LocalOperatorSession {
    pub scope: SessionScope,
    pub consent_granted: bool,
    pub stop_engaged: bool,
    pub stop_file_path: Option<String>,
    pub stop_file_usable: bool,
    pub expires_at: Option<u64>,
    pub expires_file_path: Option<String>,
    pub allowed_hwnd: Option<u64>,
    pub allowed_pid: Option<u32>,
    pub native_execution_allowed: bool,
    pub config_errors: Vec<String>,
    pub now_secs: u64,
}

fn parse_scope_env(raw: Option<&str>, errors: &mut Vec<String>) -> SessionScope {
    match raw.map(str::trim) {
        None | Some("") | Some("window") => SessionScope::Window,
        Some("desktop") => SessionScope::Desktop,
        Some(_) => {
            errors.push(
                "malformed SMH_GUI_INPUT_SCOPE (expected 'window' or 'desktop')".to_string(),
            );
            SessionScope::Window
        }
    }
}

fn parse_bool_env(name: &str, raw: Option<&str>, errors: &mut Vec<String>) -> bool {
    match raw.map(str::trim) {
        None | Some("") | Some("0") => false,
        Some("1") => true,
        Some(_) => {
            errors.push(format!("malformed {name} (expected '0' or '1')"));
            false
        }
    }
}

fn parse_nonzero_u64_env(name: &str, raw: Option<&str>, errors: &mut Vec<String>) -> Option<u64> {
    match raw.map(str::trim) {
        None | Some("") => None,
        Some(v) => match v.parse::<u64>() {
            Ok(n) if n > 0 => Some(n),
            _ => {
                errors.push(format!(
                    "malformed or zero {name} (expected positive integer)"
                ));
                None
            }
        },
    }
}

fn parse_nonzero_u32_env(name: &str, raw: Option<&str>, errors: &mut Vec<String>) -> Option<u32> {
    match raw.map(str::trim) {
        None | Some("") => None,
        Some(v) => match v.parse::<u32>() {
            Ok(n) if n > 0 => Some(n),
            _ => {
                errors.push(format!(
                    "malformed or zero {name} (expected positive integer)"
                ));
                None
            }
        },
    }
}

fn inspect_stop_file(path_opt: Option<&str>, errors: &mut Vec<String>) -> (bool, bool) {
    let Some(raw) = path_opt else {
        return (false, false);
    };
    let p = Path::new(raw);
    if p.file_name().is_none() {
        errors
            .push("SMH_GUI_INPUT_STOP_FILE must point to a file path, not a directory".to_string());
        return (true, false);
    }
    match fs::metadata(p) {
        Ok(meta) => {
            if meta.is_dir() {
                errors.push(
                    "SMH_GUI_INPUT_STOP_FILE points to a directory, not a stop file".to_string(),
                );
                (true, false)
            } else {
                // Stop file exists -> emergency stop engaged.
                (true, true)
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let parent = p.parent().filter(|d| !d.as_os_str().is_empty());
            match parent {
                Some(dir) => match fs::metadata(dir) {
                    Ok(meta) if meta.is_dir() => match fs::read_dir(dir) {
                        Ok(_) => (false, true),
                        Err(re) => {
                            errors.push(format!(
                                "SMH_GUI_INPUT_STOP_FILE parent directory is inaccessible: {re}"
                            ));
                            (false, false)
                        }
                    },
                    Ok(_) => {
                        errors.push(
                            "SMH_GUI_INPUT_STOP_FILE parent path is not a directory".to_string(),
                        );
                        (false, false)
                    }
                    Err(me) => {
                        errors.push(format!(
                            "SMH_GUI_INPUT_STOP_FILE parent directory is missing or inaccessible: {me}"
                        ));
                        (false, false)
                    }
                },
                None => {
                    errors.push(
                        "SMH_GUI_INPUT_STOP_FILE must include an existing parent directory"
                            .to_string(),
                    );
                    (false, false)
                }
            }
        }
        Err(e) => {
            errors.push(format!("SMH_GUI_INPUT_STOP_FILE is inaccessible: {e}"));
            (true, false)
        }
    }
}

fn inspect_expires_file(path_opt: Option<&str>, errors: &mut Vec<String>) -> Option<u64> {
    let raw = path_opt?;
    let p = Path::new(raw);
    if p.file_name().is_none() {
        errors.push(
            "SMH_GUI_INPUT_EXPIRES_FILE must point to a file path, not a directory".to_string(),
        );
        return None;
    }
    match fs::metadata(p) {
        Ok(meta) => {
            if meta.is_dir() {
                errors.push(
                    "SMH_GUI_INPUT_EXPIRES_FILE points to a directory, not a lease file"
                        .to_string(),
                );
                return None;
            }
            if meta.len() > 64 {
                errors.push(
                    "SMH_GUI_INPUT_EXPIRES_FILE exceeds maximum allowed size (64 bytes)"
                        .to_string(),
                );
                return None;
            }
        }
        Err(e) => {
            errors.push(format!(
                "SMH_GUI_INPUT_EXPIRES_FILE is missing or inaccessible: {e}"
            ));
            return None;
        }
    }
    let mut buf = Vec::with_capacity(65);
    match fs::File::open(p).and_then(|f| f.take(65).read_to_end(&mut buf)) {
        Ok(_) => {
            if buf.len() > 64 {
                errors.push(
                    "SMH_GUI_INPUT_EXPIRES_FILE exceeds maximum allowed size (64 bytes)"
                        .to_string(),
                );
                return None;
            }
            let text = match std::str::from_utf8(&buf) {
                Ok(s) => s.trim(),
                Err(_) => {
                    errors.push("SMH_GUI_INPUT_EXPIRES_FILE is not valid UTF-8".to_string());
                    return None;
                }
            };
            match text.parse::<u64>() {
                Ok(n) if n > 0 => Some(n),
                _ => {
                    errors.push(
                        "malformed or zero SMH_GUI_INPUT_EXPIRES_FILE (expected positive integer unix epoch)"
                            .to_string(),
                    );
                    None
                }
            }
        }
        Err(e) => {
            errors.push(format!(
                "SMH_GUI_INPUT_EXPIRES_FILE could not be read: {e}"
            ));
            None
        }
    }
}

impl LocalOperatorSession {
    /// Reads operator-controlled local environment and stop-switch / lease files.
    /// Remote agents cannot set or override these controls via plugin RPC.
    /// Any malformed or inaccessible configured control fails closed.
    pub fn from_env() -> Self {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Self::from_raw_with_scope(
            env::var("SMH_GUI_INPUT_SCOPE").ok().as_deref(),
            env::var("SMH_GUI_INPUT_CONSENT").ok().as_deref(),
            env::var("SMH_GUI_INPUT_STOP").ok().as_deref(),
            env::var("SMH_GUI_INPUT_STOP_FILE").ok().as_deref(),
            env::var("SMH_GUI_INPUT_EXPIRES_AT").ok().as_deref(),
            env::var("SMH_GUI_INPUT_EXPIRES_FILE").ok().as_deref(),
            env::var("SMH_GUI_INPUT_ALLOWED_HWND").ok().as_deref(),
            env::var("SMH_GUI_INPUT_ALLOWED_PID").ok().as_deref(),
            env::var("SMH_GUI_INPUT_ALLOW_NATIVE").ok().as_deref(),
            now_secs,
        )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub fn from_raw(
        consent_raw: Option<&str>,
        stop_raw: Option<&str>,
        stop_file_raw: Option<&str>,
        expires_raw: Option<&str>,
        allowed_hwnd_raw: Option<&str>,
        allowed_pid_raw: Option<&str>,
        allow_native_raw: Option<&str>,
        now_secs: u64,
    ) -> Self {
        Self::from_raw_with_scope(
            None,
            consent_raw,
            stop_raw,
            stop_file_raw,
            expires_raw,
            None,
            allowed_hwnd_raw,
            allowed_pid_raw,
            allow_native_raw,
            now_secs,
        )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub fn from_raw_with_expires_file(
        consent_raw: Option<&str>,
        stop_raw: Option<&str>,
        stop_file_raw: Option<&str>,
        expires_raw: Option<&str>,
        expires_file_raw: Option<&str>,
        allowed_hwnd_raw: Option<&str>,
        allowed_pid_raw: Option<&str>,
        allow_native_raw: Option<&str>,
        now_secs: u64,
    ) -> Self {
        Self::from_raw_with_scope(
            None,
            consent_raw,
            stop_raw,
            stop_file_raw,
            expires_raw,
            expires_file_raw,
            allowed_hwnd_raw,
            allowed_pid_raw,
            allow_native_raw,
            now_secs,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn from_raw_with_scope(
        scope_raw: Option<&str>,
        consent_raw: Option<&str>,
        stop_raw: Option<&str>,
        stop_file_raw: Option<&str>,
        expires_raw: Option<&str>,
        expires_file_raw: Option<&str>,
        allowed_hwnd_raw: Option<&str>,
        allowed_pid_raw: Option<&str>,
        allow_native_raw: Option<&str>,
        now_secs: u64,
    ) -> Self {
        let mut config_errors = Vec::new();
        let scope = parse_scope_env(scope_raw, &mut config_errors);
        let consent_granted =
            parse_bool_env("SMH_GUI_INPUT_CONSENT", consent_raw, &mut config_errors);
        let stop_env = parse_bool_env("SMH_GUI_INPUT_STOP", stop_raw, &mut config_errors);
        let stop_file_path = stop_file_raw
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let (stop_file_present, stop_file_usable) =
            inspect_stop_file(stop_file_path.as_deref(), &mut config_errors);
        let expires_file_path = expires_file_raw
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let expires_at = if expires_file_path.is_some() {
            inspect_expires_file(expires_file_path.as_deref(), &mut config_errors)
        } else {
            parse_nonzero_u64_env("SMH_GUI_INPUT_EXPIRES_AT", expires_raw, &mut config_errors)
        };
        let allowed_hwnd = parse_nonzero_u64_env(
            "SMH_GUI_INPUT_ALLOWED_HWND",
            allowed_hwnd_raw,
            &mut config_errors,
        );
        let allowed_pid = parse_nonzero_u32_env(
            "SMH_GUI_INPUT_ALLOWED_PID",
            allowed_pid_raw,
            &mut config_errors,
        );
        let native_execution_allowed = parse_bool_env(
            "SMH_GUI_INPUT_ALLOW_NATIVE",
            allow_native_raw,
            &mut config_errors,
        );
        Self {
            scope,
            consent_granted,
            stop_engaged: stop_env || stop_file_present,
            stop_file_path,
            stop_file_usable,
            expires_at,
            expires_file_path,
            allowed_hwnd,
            allowed_pid,
            native_execution_allowed,
            config_errors,
            now_secs,
        }
    }

    pub fn remaining_secs(&self) -> Option<u64> {
        self.expires_at.map(|exp| exp.saturating_sub(self.now_secs))
    }

    /// Validates native session readiness (without checking a specific RPC target).
    pub fn validate_native_session_controls(&self) -> Result<(), String> {
        if !self.config_errors.is_empty() {
            return Err(format!(
                "invalid local operator session configuration (failing closed): {}",
                self.config_errors.join("; ")
            ));
        }
        if self.stop_engaged {
            return Err("input session stopped by local operator emergency stop".to_string());
        }
        if !self.consent_granted {
            return Err(
                "local operator consent is not active (set SMH_GUI_INPUT_CONSENT=1 on local device)"
                    .to_string(),
            );
        }
        if self.scope == SessionScope::Window
            && (self.allowed_hwnd.is_none() || self.allowed_pid.is_none())
        {
            return Err(
                "native input in window scope requires BOTH nonzero SMH_GUI_INPUT_ALLOWED_HWND and SMH_GUI_INPUT_ALLOWED_PID"
                    .to_string(),
            );
        }
        let exp = self.expires_at.ok_or_else(|| {
            "native input requires a finite future SMH_GUI_INPUT_EXPIRES_AT (unix epoch seconds)"
                .to_string()
        })?;
        if self.now_secs >= exp {
            return Err("local operator input session has expired".to_string());
        }
        if exp.saturating_sub(self.now_secs) > MAX_NATIVE_SESSION_SECS {
            return Err(format!(
                "SMH_GUI_INPUT_EXPIRES_AT exceeds maximum native session horizon ({MAX_NATIVE_SESSION_SECS} s)"
            ));
        }
        if self.stop_file_path.is_none() || !self.stop_file_usable {
            return Err(
                "native input requires a usable local SMH_GUI_INPUT_STOP_FILE path (existing accessible parent directory)"
                    .to_string(),
            );
        }
        Ok(())
    }

    pub fn check_authorized_for_desktop(&self, require_native_session: bool) -> Result<(), String> {
        if !self.config_errors.is_empty() {
            return Err(format!(
                "invalid local operator session configuration (failing closed): {}",
                self.config_errors.join("; ")
            ));
        }
        if self.stop_engaged {
            return Err("input session stopped by local operator emergency stop".to_string());
        }
        if !self.consent_granted {
            return Err(
                "local operator consent is not active (set SMH_GUI_INPUT_CONSENT=1 on local device)"
                    .to_string(),
            );
        }
        if self.scope != SessionScope::Desktop {
            return Err(
                "desktop-wide operations without 'target' require desktop session scope (SMH_GUI_INPUT_SCOPE=desktop)"
                    .to_string(),
            );
        }
        if require_native_session {
            self.validate_native_session_controls()?;
        } else if let Some(exp) = self.expires_at {
            if self.now_secs >= exp {
                return Err("local operator input session has expired".to_string());
            }
        }
        Ok(())
    }

    pub fn check_authorized_for_target(
        &self,
        target: &TargetWindowSpec,
        require_native_session: bool,
    ) -> Result<(), String> {
        if !self.config_errors.is_empty() {
            return Err(format!(
                "invalid local operator session configuration (failing closed): {}",
                self.config_errors.join("; ")
            ));
        }
        if self.stop_engaged {
            return Err("input session stopped by local operator emergency stop".to_string());
        }
        if !self.consent_granted {
            return Err(
                "local operator consent is not active (set SMH_GUI_INPUT_CONSENT=1 on local device)"
                    .to_string(),
            );
        }
        if require_native_session {
            self.validate_native_session_controls()?;
        } else if let Some(exp) = self.expires_at {
            if self.now_secs >= exp {
                return Err("local operator input session has expired".to_string());
            }
        }
        if self.scope == SessionScope::Window {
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
        }
        Ok(())
    }
}
