//! Control-directed Windows UI Automation (UIA) write/invoke primitives.
//! Strictly lives in `windows_gui_input` (never in read-only `windows_gui_read`),
//! uses direct Win32 COM FFI (`ole32`/`oleaut32`) with zero extra crate dependencies,
//! never auto-focuses or retries, and fails closed on password/read-only/disabled/ambiguous controls.

use crate::policy::RectPx;
use serde::{Deserialize, Serialize};

pub const DEFAULT_UIA_ACTION_TIMEOUT_MS: u64 = 3_000;
pub const MIN_UIA_ACTION_TIMEOUT_MS: u64 = 100;
pub const HARD_UIA_ACTION_TIMEOUT_MS: u64 = 5_000;

#[derive(Debug, Clone, Deserialize)]
pub struct UiaControlSelector {
    pub role: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub automation_id: Option<String>,
    #[serde(default)]
    pub expected_bounds_px: Option<RectPx>,
    #[serde(default)]
    pub expected_runtime_id: Option<Vec<i32>>,
}

impl UiaControlSelector {
    pub fn validate(&self) -> Result<(), String> {
        if self.role.trim().is_empty() {
            return Err("selector.role must be a non-empty UIA control role (e.g. 'Edit', 'Button')".to_string());
        }
        let has_name = self.name.as_deref().is_some_and(|s| !s.is_empty());
        let has_auto_id = self.automation_id.as_deref().is_some_and(|s| !s.is_empty());
        let has_rt = self.expected_runtime_id.as_deref().is_some_and(|r| !r.is_empty());
        if !has_name && !has_auto_id && !has_rt {
            return Err("selector requires at least one non-empty 'name', 'automation_id', or 'expected_runtime_id'".to_string());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct UiaElementInfo {
    pub role: String,
    pub name: String,
    pub automation_id: String,
    pub bounds_px: RectPx,
}

pub const UIA_TRAVERSAL_VIEW: &str = "FindAll(TreeScope_Descendants, TrueCondition)";
pub const UIA_DPI_AWARENESS: &str = "per_monitor_v2";
pub const MAX_DIAGNOSTIC_CANDIDATES: usize = 3;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct UiaCandidateSummary {
    pub role: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub automation_id: String,
    pub bounds_px: RectPx,
    pub offscreen_hr: String,
    pub is_offscreen: bool,
    pub password_hr: String,
    pub is_password: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_pattern_supported: Option<bool>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[derive(Default)]
pub struct UiaResolutionDiagnostics {
    pub traversal_view: String,
    pub dpi_awareness: String,
    pub total_descendants: usize,
    pub role_matches: usize,
    pub offscreen_or_hr_skipped: usize,
    pub password_or_hr_skipped: usize,
    pub name_matches: usize,
    pub automation_id_matches: usize,
    pub bounds_matches: usize,
    pub final_matches: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sample_candidates: Vec<UiaCandidateSummary>,
}

impl UiaResolutionDiagnostics {
    pub fn compact_summary(&self) -> String {
        let mut s = format!(
            "view={} dpi={} descendants={} role_matches={} offscreen_skipped={} password_skipped={} name_matches={} id_matches={} bounds_matches={} final_matches={}",
            self.traversal_view,
            self.dpi_awareness,
            self.total_descendants,
            self.role_matches,
            self.offscreen_or_hr_skipped,
            self.password_or_hr_skipped,
            self.name_matches,
            self.automation_id_matches,
            self.bounds_matches,
            self.final_matches,
        );
        if !self.sample_candidates.is_empty() {
            s.push_str(" candidates=[");
            for (i, c) in self.sample_candidates.iter().enumerate() {
                if i > 0 {
                    s.push_str("; ");
                }
                let pat = match c.target_pattern_supported {
                    Some(true) => "pat=yes",
                    Some(false) => "pat=no",
                    None => "pat=n/a",
                };
                s.push_str(&format!(
                    "{} name={:?} id={:?} bounds=({},{},{}x{}) off_hr={} off={} pw_hr={} pw={} {}",
                    c.role,
                    c.name,
                    c.automation_id,
                    c.bounds_px.x,
                    c.bounds_px.y,
                    c.bounds_px.width,
                    c.bounds_px.height,
                    c.offscreen_hr,
                    c.is_offscreen,
                    c.password_hr,
                    c.is_password,
                    pat
                ));
            }
            s.push(']');
        }
        s
    }
}

pub fn truncate_diag_label(input: &str, max_chars: usize) -> String {
    let mut out: String = input.chars().take(max_chars).collect();
    if input.chars().count() > max_chars {
        out.push_str("...");
    }
    out
}

#[derive(Debug, Clone, Serialize)]
pub struct UiaSetValueOutcome {
    pub element: UiaElementInfo,
    pub written_utf8_bytes: usize,
    pub readback_utf8_bytes: usize,
    pub verified_value_matches: bool,
    pub immediate_readback_matches: bool,
    pub readback_scope: &'static str,
    pub independent_verification_required: bool,
    pub foreground_before_hwnd: u64,
    pub foreground_after_hwnd: u64,
    pub foreground_changed: bool,
    pub diagnostics: UiaResolutionDiagnostics,
    pub elapsed_ms: u64,
}


#[derive(Debug, Clone, Serialize)]
pub struct UiaToggleOutcome {
    pub element: UiaElementInfo,
    pub toggle_state_before: String,
    pub toggle_state_after: String,
    pub state_changed: bool,
    pub readback_scope: &'static str,
    pub independent_verification_required: bool,
    pub foreground_before_hwnd: u64,
    pub foreground_after_hwnd: u64,
    pub foreground_changed: bool,
    pub diagnostics: UiaResolutionDiagnostics,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct UiaSelectOutcome {
    pub element: UiaElementInfo,
    pub is_selected_before: bool,
    pub is_selected_after: bool,
    pub state_changed: bool,
    pub readback_scope: &'static str,
    pub independent_verification_required: bool,
    pub foreground_before_hwnd: u64,
    pub foreground_after_hwnd: u64,
    pub foreground_changed: bool,
    pub diagnostics: UiaResolutionDiagnostics,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct UiaExpandCollapseOutcome {
    pub element: UiaElementInfo,
    pub requested_action: String,
    pub state_before: String,
    pub state_after: Option<String>,
    pub state_changed: Option<bool>,
    pub post_read_error: Option<String>,
    pub readback_scope: &'static str,
    pub independent_verification_required: bool,
    pub foreground_before_hwnd: u64,
    pub foreground_after_hwnd: u64,
    pub foreground_changed: bool,
    pub diagnostics: UiaResolutionDiagnostics,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct UiaScrollState {
    pub horizontally_scrollable: bool,
    pub vertically_scrollable: bool,
    pub horizontal_scroll_percent: Option<f64>,
    pub vertical_scroll_percent: Option<f64>,
    pub horizontal_view_size: Option<f64>,
    pub vertical_view_size: Option<f64>,
}

impl From<smh_windows_uia_patterns::ScrollPatternSnapshot> for UiaScrollState {
    fn from(s: smh_windows_uia_patterns::ScrollPatternSnapshot) -> Self {
        Self {
            horizontally_scrollable: s.horizontally_scrollable,
            vertically_scrollable: s.vertically_scrollable,
            horizontal_scroll_percent: s.horizontal_scroll_percent,
            vertical_scroll_percent: s.vertical_scroll_percent,
            horizontal_view_size: s.horizontal_view_size,
            vertical_view_size: s.vertical_view_size,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct UiaScrollOutcome {
    pub element: UiaElementInfo,
    pub horizontal_amount: String,
    pub vertical_amount: String,
    pub state_before: UiaScrollState,
    pub state_after: Option<UiaScrollState>,
    pub state_changed: Option<bool>,
    pub post_read_error: Option<String>,
    pub readback_scope: &'static str,
    pub independent_verification_required: bool,
    pub foreground_before_hwnd: u64,
    pub foreground_after_hwnd: u64,
    pub foreground_changed: bool,
    pub diagnostics: UiaResolutionDiagnostics,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct UiaScrollIntoViewOutcome {
    pub element: UiaElementInfo,
    pub is_offscreen_before: bool,
    pub is_offscreen_after: Option<bool>,
    pub bounds_before_px: RectPx,
    pub bounds_after_px: Option<RectPx>,
    pub visibility_or_bounds_changed: Option<bool>,
    pub post_read_error: Option<String>,
    pub readback_scope: &'static str,
    pub independent_verification_required: bool,
    pub foreground_before_hwnd: u64,
    pub foreground_after_hwnd: u64,
    pub foreground_changed: bool,
    pub diagnostics: UiaResolutionDiagnostics,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct UiaRealizeItemOutcome {
    pub container: UiaElementInfo,
    pub element: UiaElementInfo,
    pub already_materialized: bool,
    pub realized: bool,
    pub supports_scroll_item_after: bool,
    pub is_offscreen_after: Option<bool>,
    pub bounds_after_px: Option<RectPx>,
    pub readback_scope: &'static str,
    pub independent_verification_required: bool,
    pub foreground_before_hwnd: u64,
    pub foreground_after_hwnd: u64,
    pub foreground_changed: bool,
    pub diagnostics: UiaResolutionDiagnostics,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct UiaRangeValueState {
    pub value: f64,
    pub minimum: f64,
    pub maximum: f64,
    pub small_change: f64,
    pub large_change: f64,
    pub is_read_only: bool,
}

impl From<smh_windows_uia_patterns::RangeValuePatternSnapshot> for UiaRangeValueState {
    fn from(s: smh_windows_uia_patterns::RangeValuePatternSnapshot) -> Self {
        Self {
            value: s.value,
            minimum: s.minimum,
            maximum: s.maximum,
            small_change: s.small_change,
            large_change: s.large_change,
            is_read_only: s.is_read_only,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct UiaSetRangeValueOutcome {
    pub element: UiaElementInfo,
    pub target_value: f64,
    pub state_before: UiaRangeValueState,
    pub state_after: Option<UiaRangeValueState>,
    pub value_changed: Option<bool>,
    pub matches_target: Option<bool>,
    pub post_read_error: Option<String>,
    pub readback_scope: &'static str,
    pub independent_verification_required: bool,
    pub foreground_before_hwnd: u64,
    pub foreground_after_hwnd: u64,
    pub foreground_changed: bool,
    pub diagnostics: UiaResolutionDiagnostics,
    pub elapsed_ms: u64,
}
#[derive(Debug, Clone, Serialize)]
pub struct UiaInvokeOutcome {
    pub element: UiaElementInfo,
    pub foreground_before_hwnd: u64,
    pub foreground_after_hwnd: u64,
    pub foreground_changed: bool,
    pub diagnostics: UiaResolutionDiagnostics,
    pub elapsed_ms: u64,
}

pub fn is_password_probe_redacted(hr: i32, is_password: i32) -> bool {
    hr < 0 || is_password != 0
}

/// Fail-closed check for UIA `get_CurrentIsOffscreen`: any failing HRESULT (`hr < 0`)
/// or non-zero `BOOL` treats the control as offscreen/unavailable.
pub fn is_offscreen_probe_hidden(hr: i32, is_offscreen: i32) -> bool {
    hr < 0 || is_offscreen != 0
}

pub fn is_password_like_control(role: &str, name: &str) -> bool {
    if role.eq_ignore_ascii_case("Edit") {
        let lower = name.to_ascii_lowercase();
        if lower.contains("password")
            || lower.contains("passcode")
            || lower.contains("passphrase")
            || lower.contains("pin code")
        {
            return true;
        }
    }
    false
}

pub const MAX_OBSERVE_VALUE_UTF8_BYTES: usize = 32 * 1024;
pub const DEFAULT_OBSERVE_TIMEOUT_MS: u64 = 1_500;
pub const MIN_OBSERVE_TIMEOUT_MS: u64 = 100;
pub const HARD_OBSERVE_TIMEOUT_MS: u64 = 3_000;
pub const DEFAULT_OBSERVE_MAX_NODES: usize = 40;
pub const HARD_OBSERVE_MAX_NODES: usize = 100;
pub const DEFAULT_OBSERVE_MAX_CHARS: usize = 2_000;
pub const HARD_OBSERVE_MAX_CHARS: usize = 8_000;

#[derive(Debug, Clone)]
pub struct UiaSetValueObserveOpts {
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct UiaValueObservation {
    pub mode: &'static str,
    pub fresh_uia_session: bool,
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<&'static str>,
    pub actual_utf8_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual_utf8_bytes_lower_bound: Option<usize>,
    pub expected_utf8_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual_sha256: Option<String>,
    pub expected_sha256: String,
    pub exact_match: bool,
    pub normalized_lf_match: bool,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub truncated_reason: Option<String>,
    pub elapsed_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct UiaInvokeObserveOpts {
    pub max_nodes: usize,
    pub max_chars: usize,
    pub interactive_only: bool,
    pub roles: Vec<String>,
    pub name_contains: Option<String>,
    pub timeout_ms: u64,
}

impl UiaInvokeObserveOpts {
    pub fn has_filters(&self) -> bool {
        self.interactive_only || !self.roles.is_empty() || self.name_contains.is_some()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct UiaObservedNode {
    pub role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_preview: Option<String>,
    pub is_enabled: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct UiaWindowObservation {
    pub mode: &'static str,
    pub fresh_uia_session: bool,
    pub status: &'static str,
    pub filtered: bool,
    pub complete: bool,
    pub truncated_by_nodes: bool,
    pub truncated_by_chars: bool,
    pub timed_out: bool,
    pub visited_nodes: usize,
    pub emitted_nodes: usize,
    pub omitted_password_nodes: usize,
    pub elapsed_ms: u64,
    pub nodes: Vec<UiaObservedNode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

pub fn normalize_line_endings_lf(s: &str) -> String {
    s.replace("\r\n", "\n").replace('\r', "\n")
}

pub fn decode_utf16_bounded(units: &[u16], max_utf8_bytes: usize) -> Result<(String, bool), String> {
    let mut out = String::with_capacity(units.len().min(max_utf8_bytes));
    let mut truncated = false;
    for decoded in std::char::decode_utf16(units.iter().copied()) {
        let ch = decoded.map_err(|_| "invalid UTF-16 unpaired surrogate in control value".to_string())?;
        if out.len() + ch.len_utf8() > max_utf8_bytes {
            truncated = true;
            break;
        }
        out.push(ch);
    }
    Ok((out, truncated))
}

pub fn build_value_observation(
    source: &'static str,
    actual: Option<&str>,
    truncated: bool,
    truncated_reason: Option<String>,
    actual_lower_bound: Option<usize>,
    expected_value: &str,
    elapsed_ms: u64,
) -> UiaValueObservation {
    let expected_sha256 = sha256_hex(expected_value.as_bytes());
    let expected_utf8_bytes = expected_value.len();
    if truncated {
        return UiaValueObservation {
            mode: "verify_value",
            fresh_uia_session: true,
            status: "mismatch",
            source: Some(source),
            actual_utf8_bytes: None,
            actual_utf8_bytes_lower_bound: actual_lower_bound,
            expected_utf8_bytes,
            actual_sha256: None,
            expected_sha256,
            exact_match: false,
            normalized_lf_match: false,
            truncated: true,
            truncated_reason,
            elapsed_ms,
            error: None,
        };
    }
    let text = actual.unwrap_or("");
    let actual_sha256 = sha256_hex(text.as_bytes());
    let exact_match = text.as_bytes() == expected_value.as_bytes();
    let normalized_lf_match =
        exact_match || normalize_line_endings_lf(text) == normalize_line_endings_lf(expected_value);
    UiaValueObservation {
        mode: "verify_value",
        fresh_uia_session: true,
        status: if exact_match { "ok" } else { "mismatch" },
        source: Some(source),
        actual_utf8_bytes: Some(text.len()),
        actual_utf8_bytes_lower_bound: None,
        expected_utf8_bytes,
        actual_sha256: Some(actual_sha256),
        expected_sha256,
        exact_match,
        normalized_lf_match,
        truncated: false,
        truncated_reason: None,
        elapsed_ms,
        error: None,
    }
}

pub fn value_observation_error(
    status: &'static str,
    expected_value: &str,
    elapsed_ms: u64,
    error: String,
) -> UiaValueObservation {
    UiaValueObservation {
        mode: "verify_value",
        fresh_uia_session: true,
        status,
        source: None,
        actual_utf8_bytes: None,
        actual_utf8_bytes_lower_bound: None,
        expected_utf8_bytes: expected_value.len(),
        actual_sha256: None,
        expected_sha256: sha256_hex(expected_value.as_bytes()),
        exact_match: false,
        normalized_lf_match: false,
        truncated: false,
        truncated_reason: None,
        elapsed_ms,
        error: Some(error),
    }
}

pub fn window_observation_error(
    status: &'static str,
    filtered: bool,
    elapsed_ms: u64,
    error: String,
) -> UiaWindowObservation {
    UiaWindowObservation {
        mode: "window_summary",
        fresh_uia_session: true,
        status,
        filtered,
        complete: false,
        truncated_by_nodes: false,
        truncated_by_chars: false,
        timed_out: status == "timeout",
        visited_nodes: 0,
        emitted_nodes: 0,
        omitted_password_nodes: 0,
        elapsed_ms,
        nodes: Vec::new(),
        error: Some(error),
    }
}

pub fn is_interactive_role(role: &str) -> bool {
    matches!(
        role,
        "Button"
            | "CheckBox"
            | "ComboBox"
            | "Edit"
            | "Hyperlink"
            | "ListItem"
            | "MenuItem"
            | "RadioButton"
            | "Slider"
            | "TabItem"
            | "TreeItem"
    )
}

pub fn role_matches_observe_filter(role: &str, opts: &UiaInvokeObserveOpts) -> bool {
    if opts.interactive_only && !is_interactive_role(role) {
        return false;
    }
    if !opts.roles.is_empty() && !opts.roles.iter().any(|r| r.eq_ignore_ascii_case(role)) {
        return false;
    }
    true
}

#[cfg(not(windows))]
pub fn observe_control_value_fresh_native(
    _hwnd: u64,
    _selector: &UiaControlSelector,
    expected_value: &str,
    _opts: &UiaSetValueObserveOpts,
) -> UiaValueObservation {
    value_observation_error(
        "error",
        expected_value,
        0,
        "unsupported platform: UIA observation requires Windows".to_string(),
    )
}

#[cfg(not(windows))]
pub fn observe_window_summary_fresh_native(
    _hwnd: u64,
    opts: &UiaInvokeObserveOpts,
) -> UiaWindowObservation {
    window_observation_error(
        "error",
        opts.has_filters(),
        0,
        "unsupported platform: UIA observation requires Windows".to_string(),
    )
}

#[cfg(not(windows))]
pub fn uia_set_value_native(
    _hwnd: u64,
    _selector: &UiaControlSelector,
    _value: &str,
    _timeout_ms: u64,
    _pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
) -> Result<UiaSetValueOutcome, String> {
    Err("unsupported platform: windows_gui_input UIA actions require Windows".to_string())
}

#[cfg(not(windows))]
pub fn uia_invoke_native(
    _hwnd: u64,
    _selector: &UiaControlSelector,
    _timeout_ms: u64,
    _pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
) -> Result<UiaInvokeOutcome, String> {
    Err("unsupported platform: windows_gui_input UIA actions require Windows".to_string())
}

#[cfg(windows)]
#[allow(clippy::upper_case_acronyms)]
mod win_uia {
    use super::*;
    use std::ffi::c_void;
    use std::ptr;
    use std::time::{Duration, Instant};

    type HRESULT = i32;
    type BOOL = i32;
    type ULONG = u32;
    type BSTR = *mut u16;
    type HWND = *mut c_void;

    const COINIT_MULTITHREADED: u32 = 0x0;
    const CLSCTX_INPROC_SERVER: u32 = 0x1;
    const RPC_E_CHANGED_MODE: HRESULT = -2147417850;
    const TREE_SCOPE_DESCENDANTS: i32 = 4;
    const UIA_INVOKE_PATTERN_ID: i32 = 10000;
    const UIA_VALUE_PATTERN_ID: i32 = 10002;
    const UIA_TEXT_PATTERN_ID: i32 = 10014;
    const IID_IUI_AUTOMATION_TEXT_PATTERN: GUID = GUID {
        data1: 0x32eba289,
        data2: 0x3583,
        data3: 0x42c9,
        data4: [0x9c, 0x59, 0x3b, 0x6d, 0x9a, 0x1e, 0x9b, 0x6a],
    };

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct GUID { data1: u32, data2: u16, data3: u16, data4: [u8; 8] }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct RECT { left: i32, top: i32, right: i32, bottom: i32 }

    const CLSID_CUI_AUTOMATION: GUID = GUID {
        data1: 0xff48_dba4, data2: 0x60ef, data3: 0x4201,
        data4: [0xaa, 0x87, 0x54, 0x10, 0x3e, 0xef, 0x59, 0x4e],
    };
    const IID_IUI_AUTOMATION: GUID = GUID {
        data1: 0x30cb_e57d, data2: 0xd9d0, data3: 0x452a,
        data4: [0xab, 0x13, 0x7a, 0xc5, 0xac, 0x48, 0x25, 0xee],
    };
    const IID_IUI_AUTOMATION_INVOKE_PATTERN: GUID = GUID {
        data1: 0xfb37_7fbe, data2: 0x8ea6, data3: 0x46d5,
        data4: [0x9c, 0x73, 0x64, 0x99, 0x64, 0x2d, 0x30, 0x59],
    };
    const IID_IUI_AUTOMATION_VALUE_PATTERN: GUID = GUID {
        data1: 0xa94c_d8b1, data2: 0x0844, data3: 0x4cd6,
        data4: [0x9d, 0x2d, 0x64, 0x05, 0x37, 0xab, 0x39, 0xe9],
    };

    #[repr(C)]
    struct ComUnknown { vtbl: *const *const c_void }
    struct ComPtr(*mut ComUnknown);
    impl ComPtr {
        fn new(ptr: *mut c_void) -> Option<Self> {
            if ptr.is_null() { None } else { Some(Self(ptr as *mut ComUnknown)) }
        }
        fn as_ptr(&self) -> *mut c_void { self.0 as *mut c_void }
        unsafe fn vtbl_fn(&self, index: usize) -> *const c_void { *(*self.0).vtbl.add(index) }
    }
    impl Drop for ComPtr {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let release: unsafe extern "system" fn(*mut c_void) -> ULONG =
                        std::mem::transmute(self.vtbl_fn(2));
                    let _ = release(self.as_ptr());
                }
            }
        }
    }

    #[link(name = "ole32")]
    extern "system" {
        fn CoInitializeEx(pv_reserved: *mut c_void, dw_co_init: u32) -> HRESULT;
        fn CoUninitialize();
        fn CoCreateInstance(
            rclsid: *const GUID, punk_outer: *mut c_void, dw_cls_context: u32,
            riid: *const GUID, ppv: *mut *mut c_void,
        ) -> HRESULT;
    }
    #[link(name = "oleaut32")]
    extern "system" {
        fn SysAllocStringLen(str_in: *const u16, ui: u32) -> BSTR;
        fn SysFreeString(bstr: BSTR);
        fn SysStringLen(bstr: BSTR) -> u32;
    }

    struct ComGuard(bool);
    impl Drop for ComGuard {
        fn drop(&mut self) { if self.0 { unsafe { CoUninitialize() }; } }
    }

    struct BstrGuard(BSTR);
    impl BstrGuard {
        fn from_str(s: &str) -> Result<Self, String> {
            let utf16: Vec<u16> = s.encode_utf16().collect();
            let len = u32::try_from(utf16.len()).map_err(|_| "UIA BSTR length overflow".to_string())?;
            let ptr = unsafe { SysAllocStringLen(utf16.as_ptr(), len) };
            if ptr.is_null() { return Err("SysAllocStringLen failed".to_string()); }
            Ok(Self(ptr))
        }
        fn as_bstr(&self) -> BSTR { self.0 }
    }
    impl Drop for BstrGuard {
        fn drop(&mut self) {
            if !self.0.is_null() { unsafe { SysFreeString(self.0) }; self.0 = ptr::null_mut(); }
        }
    }

    fn bstr_to_string_and_free(bstr: BSTR) -> String {
        if bstr.is_null() { return String::new(); }
        unsafe {
            let len = SysStringLen(bstr) as usize;
            let slice = std::slice::from_raw_parts(bstr, len);
            let out = String::from_utf16_lossy(slice);
            SysFreeString(bstr);
            out
        }
    }

    fn control_type_name(id: i32) -> &'static str {
        match id {
            50000 => "Button", 50001 => "Calendar", 50002 => "CheckBox",
            50003 => "ComboBox", 50004 => "Edit", 50005 => "Hyperlink",
            50006 => "Image", 50007 => "ListItem", 50008 => "List",
            50009 => "Menu", 50010 => "MenuBar", 50011 => "MenuItem",
            50012 => "ProgressBar", 50013 => "RadioButton", 50014 => "ScrollBar",
            50015 => "Slider", 50016 => "Spinner", 50017 => "StatusBar",
            50018 => "Tab", 50019 => "TabItem", 50020 => "Text",
            50021 => "ToolBar", 50022 => "ToolTip", 50023 => "Tree",
            50024 => "TreeItem", 50025 => "Custom", 50026 => "Group",
            50027 => "Thumb", 50028 => "DataGrid", 50029 => "DataItem",
            50030 => "Document", 50031 => "SplitButton", 50032 => "Window",
            50033 => "Pane", 50034 => "Header", 50035 => "HeaderItem",
            50036 => "Table", 50037 => "TitleBar", 50038 => "Separator",
            50039 => "SemanticZoom", 50040 => "AppBar", _ => "Unknown",
        }
    }
    fn probe_pattern_supported(elem: &ComPtr, pattern_id: i32, iid: &GUID) -> bool {
        let mut pat_raw: *mut c_void = ptr::null_mut();
        let hr = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, i32, *const GUID, *mut *mut c_void) -> HRESULT =
                std::mem::transmute(elem.vtbl_fn(14));
            f(elem.as_ptr(), pattern_id, iid, &mut pat_raw)
        };
        if hr >= 0 {
            let _ = ComPtr::new(pat_raw);
            !pat_raw.is_null()
        } else {
            false
        }
    }

    // UIA normally focuses controls before invoking action patterns. Use the
    // Windows 8+ IUIAutomation2 setting, fail closed on incompatibility, and
    // keep the configured client alive throughout the action.
    // Microsoft: IUIAutomation2::put_AutoSetFocus/get_AutoSetFocus.
    fn require_auto_set_focus_disabled(
        set_false: impl FnOnce() -> Result<(), String>,
        read_back: impl FnOnce() -> Result<bool, String>,
    ) -> Result<(), String> {
        set_false()?;
        if read_back()? {
            return Err("IUIAutomation2 AutoSetFocus readback was true; refusing semantic input".to_string());
        }
        Ok(())
    }

    fn create_semantic_uia() -> Result<ComPtr, String> {
        use windows::core::Interface;
        use windows::Win32::System::Com::{CoCreateInstance as create_instance, CLSCTX_INPROC_SERVER as INPROC};
        use windows::Win32::UI::Accessibility::{CUIAutomation8, IUIAutomation2};
        let uia: IUIAutomation2 = unsafe { create_instance(&CUIAutomation8, None, INPROC) }
            .map_err(|e| format!("CoCreateInstance(CUIAutomation8/IUIAutomation2) failed: {e}; refusing semantic input"))?;
        require_auto_set_focus_disabled(
            || unsafe { uia.SetAutoSetFocus(false) }
                .map_err(|e| format!("IUIAutomation2::SetAutoSetFocus(false) failed: {e}; refusing semantic input")),
            || unsafe { uia.AutoSetFocus() }
                .map(|v| v.as_bool())
                .map_err(|e| format!("IUIAutomation2::AutoSetFocus readback failed: {e}; refusing semantic input")),
        )?;
        // IUIAutomation2 inherits IUIAutomation; the existing base-interface
        // vtable calls remain valid. Transfer one owned COM reference.
        ComPtr::new(uia.into_raw()).ok_or_else(|| "CUIAutomation8 returned null".to_string())
    }

    fn resolve_unique_element(
        hwnd: u64,
        selector: &UiaControlSelector,
        target_pattern_id: i32,
        target_pattern_iid: &GUID,
        deadline: Instant,
    ) -> Result<(ComGuard, ComPtr, ComPtr, UiaElementInfo, UiaResolutionDiagnostics), String> {
        resolve_unique_element_with_opts(
            hwnd, selector, target_pattern_id, target_pattern_iid, deadline, false,
        )
    }

    fn resolve_unique_element_with_opts(
        hwnd: u64,
        selector: &UiaControlSelector,
        target_pattern_id: i32,
        target_pattern_iid: &GUID,
        deadline: Instant,
        allow_offscreen: bool,
    ) -> Result<(ComGuard, ComPtr, ComPtr, UiaElementInfo, UiaResolutionDiagnostics), String> {
        let hr_init = unsafe { CoInitializeEx(ptr::null_mut(), COINIT_MULTITHREADED) };
        let com_guard = if hr_init >= 0 {
            ComGuard(true)
        } else if hr_init == RPC_E_CHANGED_MODE {
            ComGuard(false)
        } else {
            return Err(format!("CoInitializeEx failed (HRESULT 0x{:08x})", hr_init as u32));
        };

        let uia = create_semantic_uia()?;

        let mut root_raw: *mut c_void = ptr::null_mut();
        let hr_el = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, HWND, *mut *mut c_void) -> HRESULT =
                std::mem::transmute(uia.vtbl_fn(6));
            f(uia.as_ptr(), hwnd as usize as HWND, &mut root_raw)
        };
        if hr_el < 0 {
            return Err(format!("UIAutomation ElementFromHandle failed for hwnd {hwnd} (HRESULT 0x{:08x})", hr_el as u32));
        }
        let root = ComPtr::new(root_raw)
            .ok_or_else(|| format!("UIAutomation ElementFromHandle returned null for hwnd {hwnd}"))?;

        let mut cond_raw: *mut c_void = ptr::null_mut();
        let hr_cond = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT =
                std::mem::transmute(uia.vtbl_fn(21));
            f(uia.as_ptr(), &mut cond_raw)
        };
        if hr_cond < 0 {
            return Err(format!("UIAutomation CreateTrueCondition failed (HRESULT 0x{:08x})", hr_cond as u32));
        }
        let true_cond = ComPtr::new(cond_raw)
            .ok_or_else(|| "UIAutomation CreateTrueCondition returned null".to_string())?;

        let find_all = |r: &ComPtr, c: &ComPtr| -> Result<(ComPtr, i32), String> {
            let mut arr_raw: *mut c_void = ptr::null_mut();
            let hr = unsafe {
                let f: unsafe extern "system" fn(*mut c_void, i32, *mut c_void, *mut *mut c_void) -> HRESULT =
                    std::mem::transmute(r.vtbl_fn(6));
                f(r.as_ptr(), TREE_SCOPE_DESCENDANTS, c.as_ptr(), &mut arr_raw)
            };
            if hr < 0 {
                return Err(format!("UIAutomation FindAll failed (HRESULT 0x{:08x})", hr as u32));
            }
            let arr = ComPtr::new(arr_raw)
                .ok_or_else(|| "UIAutomation FindAll returned null array".to_string())?;
            let mut len: i32 = 0;
            let hr_len = unsafe {
                let f: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT =
                    std::mem::transmute(arr.vtbl_fn(3));
                f(arr.as_ptr(), &mut len)
            };
            if hr_len < 0 {
                return Err(format!("UIAutomation ElementArray::get_Length failed (HRESULT 0x{:08x})", hr_len as u32));
            }
            Ok((arr, len.max(0)))
        };

        let (mut arr, mut count) = find_all(&root, &true_cond)?;
        if count <= 20 && Instant::now() + Duration::from_millis(80) < deadline {
            std::thread::sleep(Duration::from_millis(50));
            if let Ok((retry_arr, retry_count)) = find_all(&root, &true_cond) {
                if retry_count > count {
                    arr = retry_arr;
                    count = retry_count;
                }
            }
        }

        let mut diag = UiaResolutionDiagnostics {
            traversal_view: UIA_TRAVERSAL_VIEW.to_string(),
            dpi_awareness: UIA_DPI_AWARENESS.to_string(),
            total_descendants: count as usize,
            role_matches: 0,
            offscreen_or_hr_skipped: 0,
            password_or_hr_skipped: 0,
            name_matches: 0,
            automation_id_matches: 0,
            bounds_matches: 0,
            final_matches: 0,
            sample_candidates: Vec::new(),
        };
        let mut matched: Option<(ComPtr, UiaElementInfo)> = None;

        for i in 0..count {
            if i % 16 == 0 && Instant::now() >= deadline {
                return Err(format!(
                    "UIA control resolution timed out ({})",
                    diag.compact_summary()
                ));
            }
            let mut elem_raw: *mut c_void = ptr::null_mut();
            let hr_get = unsafe {
                let f: unsafe extern "system" fn(*mut c_void, i32, *mut *mut c_void) -> HRESULT =
                    std::mem::transmute(arr.vtbl_fn(4));
                f(arr.as_ptr(), i, &mut elem_raw)
            };
            if hr_get < 0 { continue; }
            let Some(elem) = ComPtr::new(elem_raw) else { continue; };

            let mut ctrl_type: i32 = 0;
            let hr_ct = unsafe {
                let f: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT =
                    std::mem::transmute(elem.vtbl_fn(21));
                f(elem.as_ptr(), &mut ctrl_type)
            };
            if hr_ct < 0 { continue; }
            let role = control_type_name(ctrl_type);
            if !role.eq_ignore_ascii_case(selector.role.trim()) {
                continue;
            }
            diag.role_matches += 1;

            let mut is_offscreen: BOOL = 1;
            let hr_off = unsafe {
                let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT =
                    std::mem::transmute(elem.vtbl_fn(smh_windows_uia_patterns::VTBL_ELEM_CURRENT_IS_OFFSCREEN));
                f(elem.as_ptr(), &mut is_offscreen)
            };
            let offscreen_hidden = is_offscreen_probe_hidden(hr_off, is_offscreen);

            let mut is_password: BOOL = 0;
            let hr_pw = unsafe {
                let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT =
                    std::mem::transmute(elem.vtbl_fn(smh_windows_uia_patterns::VTBL_ELEM_CURRENT_IS_PASSWORD));
                f(elem.as_ptr(), &mut is_password)
            };
            let pw_redacted = is_password_probe_redacted(hr_pw, is_password);

            let mut rect = RECT::default();
            let hr_rect = unsafe {
                let f: unsafe extern "system" fn(*mut c_void, *mut RECT) -> HRESULT =
                    std::mem::transmute(elem.vtbl_fn(43));
                f(elem.as_ptr(), &mut rect)
            };
            let bounds_px = if hr_rect >= 0 {
                RectPx {
                    x: rect.left,
                    y: rect.top,
                    width: rect.right.saturating_sub(rect.left).max(0) as u32,
                    height: rect.bottom.saturating_sub(rect.top).max(0) as u32,
                }
            } else {
                RectPx { x: 0, y: 0, width: 0, height: 0 }
            };

            let name = if pw_redacted {
                String::new()
            } else {
                let mut name_bstr: BSTR = ptr::null_mut();
                unsafe {
                    let f: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT =
                        std::mem::transmute(elem.vtbl_fn(23));
                    if f(elem.as_ptr(), &mut name_bstr) >= 0 {
                        bstr_to_string_and_free(name_bstr)
                    } else {
                        String::new()
                    }
                }
            };
            let automation_id = if pw_redacted {
                String::new()
            } else {
                let mut auto_bstr: BSTR = ptr::null_mut();
                unsafe {
                    let f: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT =
                        std::mem::transmute(elem.vtbl_fn(29));
                    if f(elem.as_ptr(), &mut auto_bstr) >= 0 {
                        bstr_to_string_and_free(auto_bstr)
                    } else {
                        String::new()
                    }
                }
            };

            let safe_diag_name = if pw_redacted || is_password_like_control(role, &name) {
                String::new()
            } else {
                truncate_diag_label(&name, 48)
            };

            if diag.sample_candidates.len() < MAX_DIAGNOSTIC_CANDIDATES {
                let pat_ok = if pw_redacted {
                    None
                } else {
                    Some(probe_pattern_supported(&elem, target_pattern_id, target_pattern_iid))
                };
                diag.sample_candidates.push(UiaCandidateSummary {
                    role: role.to_string(),
                    name: safe_diag_name,
                    automation_id: truncate_diag_label(&automation_id, 48),
                    bounds_px,
                    offscreen_hr: format!("0x{:08x}", hr_off as u32),
                    is_offscreen: offscreen_hidden,
                    password_hr: format!("0x{:08x}", hr_pw as u32),
                    is_password: pw_redacted,
                    target_pattern_supported: pat_ok,
                });
            }

            if hr_off < 0 || (!allow_offscreen && offscreen_hidden) {
                diag.offscreen_or_hr_skipped += 1;
                continue;
            }
            if pw_redacted {
                diag.password_or_hr_skipped += 1;
                continue;
            }
            if let Some(ref exp_name) = selector.name {
                if &name != exp_name {
                    continue;
                }
                diag.name_matches += 1;
            }
            if let Some(ref exp_id) = selector.automation_id {
                if &automation_id != exp_id {
                    continue;
                }
                diag.automation_id_matches += 1;
            }
            if let Some(exp_bounds) = selector.expected_bounds_px {
                if bounds_px != exp_bounds {
                    continue;
                }
                diag.bounds_matches += 1;
            }
            if let Some(ref exp_rt) = selector.expected_runtime_id {
                if !exp_rt.is_empty() {
                    let live_rt = unsafe {
                        smh_windows_uia_patterns::snapshots::read_uia_runtime_id(elem.as_ptr())
                    };
                    if live_rt.as_deref() != Some(exp_rt.as_slice()) {
                        continue;
                    }
                }
            }

            diag.final_matches += 1;
            if diag.final_matches == 1 {
                matched = Some((
                    elem,
                    UiaElementInfo {
                        role: role.to_string(),
                        name,
                        automation_id,
                        bounds_px,
                    },
                ));
            } else {
                return Err(format!(
                    "ambiguous UIA selector matched multiple controls (at least {}) in hwnd {hwnd}; narrow with automation_id, name, or expected_bounds_px ({})",
                    diag.final_matches,
                    diag.compact_summary()
                ));
            }
        }

        let Some((elem, info)) = matched else {
            return Err(format!(
                "no matching visible non-password UIA control found in hwnd {hwnd} for role='{}' ({})",
                selector.role,
                diag.compact_summary()
            ));
        };
        Ok((com_guard, uia, elem, info, diag))
    }

    pub fn uia_set_value_native(
        hwnd: u64,
        selector: &UiaControlSelector,
        value: &str,
        timeout_ms: u64,
        pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
    ) -> Result<UiaSetValueOutcome, String> {
        let start = Instant::now();
        let deadline = start + Duration::from_millis(timeout_ms);
        let (_com, _uia, elem, info, diagnostics) = resolve_unique_element(hwnd, selector, UIA_VALUE_PATTERN_ID, &IID_IUI_AUTOMATION_VALUE_PATTERN, deadline)?;

        let mut is_pw: BOOL = 1;
        let hr_pw = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT =
                std::mem::transmute(elem.vtbl_fn(smh_windows_uia_patterns::VTBL_ELEM_CURRENT_IS_PASSWORD));
            f(elem.as_ptr(), &mut is_pw)
        };
        if hr_pw < 0 || is_pw != 0 || is_password_like_control(&info.role, &info.name) {
            return Err("refused uia_set_value on password-like control".to_string());
        }

        let mut is_enabled: BOOL = 0;
        let hr_en = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT =
                std::mem::transmute(elem.vtbl_fn(28));
            f(elem.as_ptr(), &mut is_enabled)
        };
        if hr_en < 0 || is_enabled == 0 {
            return Err("target UIA control is disabled or IsEnabled query failed".to_string());
        }

        let mut pat_raw: *mut c_void = ptr::null_mut();
        let hr_pat = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, i32, *const GUID, *mut *mut c_void) -> HRESULT =
                std::mem::transmute(elem.vtbl_fn(14));
            f(elem.as_ptr(), UIA_VALUE_PATTERN_ID, &IID_IUI_AUTOMATION_VALUE_PATTERN, &mut pat_raw)
        };
        if hr_pat < 0 {
            return Err(format!("target UIA control does not support ValuePattern (HRESULT 0x{:08x})", hr_pat as u32));
        }
        let pat = ComPtr::new(pat_raw)
            .ok_or_else(|| "target UIA control does not expose IUIAutomationValuePattern".to_string())?;

        let mut is_ro: BOOL = 1;
        let hr_ro = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT =
                std::mem::transmute(pat.vtbl_fn(5));
            f(pat.as_ptr(), &mut is_ro)
        };
        if hr_ro < 0 || is_ro != 0 {
            return Err("target UIA control ValuePattern is read-only or IsReadOnly query failed".to_string());
        }

        pre_mutate_recheck()?;
        let bstr = BstrGuard::from_str(value)?;
        let hr_set = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, BSTR) -> HRESULT =
                std::mem::transmute(pat.vtbl_fn(3));
            f(pat.as_ptr(), bstr.as_bstr())
        };
        if hr_set < 0 {
            return Err(format!("IUIAutomationValuePattern::SetValue failed (HRESULT 0x{:08x})", hr_set as u32));
        }

        let mut rb_bstr: BSTR = ptr::null_mut();
        let hr_rb = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT =
                std::mem::transmute(pat.vtbl_fn(4));
            f(pat.as_ptr(), &mut rb_bstr)
        };
        if hr_rb < 0 {
            return Err(format!("post-write get_CurrentValue verification failed (HRESULT 0x{:08x})", hr_rb as u32));
        }
        let readback = bstr_to_string_and_free(rb_bstr);
        let verified_value_matches = readback == value;

        Ok(UiaSetValueOutcome {
            element: info,
            written_utf8_bytes: value.len(),
            readback_utf8_bytes: readback.len(),
            verified_value_matches,
            immediate_readback_matches: verified_value_matches,
            readback_scope: "same_com_element_immediate",
            independent_verification_required: true,
            foreground_before_hwnd: 0,
            foreground_after_hwnd: 0,
            foreground_changed: false,
            diagnostics,
            elapsed_ms: start.elapsed().as_millis() as u64,
        })
    }

    pub fn uia_invoke_native(
        hwnd: u64,
        selector: &UiaControlSelector,
        timeout_ms: u64,
        pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
    ) -> Result<UiaInvokeOutcome, String> {
        let start = Instant::now();
        let deadline = start + Duration::from_millis(timeout_ms);
        let (_com, _uia, elem, info, diagnostics) = resolve_unique_element(hwnd, selector, UIA_INVOKE_PATTERN_ID, &IID_IUI_AUTOMATION_INVOKE_PATTERN, deadline)?;

        let mut is_enabled: BOOL = 0;
        let hr_en = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT =
                std::mem::transmute(elem.vtbl_fn(28));
            f(elem.as_ptr(), &mut is_enabled)
        };
        if hr_en < 0 || is_enabled == 0 {
            return Err("target UIA control is disabled or IsEnabled query failed".to_string());
        }

        let mut pat_raw: *mut c_void = ptr::null_mut();
        let hr_pat = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, i32, *const GUID, *mut *mut c_void) -> HRESULT =
                std::mem::transmute(elem.vtbl_fn(14));
            f(elem.as_ptr(), UIA_INVOKE_PATTERN_ID, &IID_IUI_AUTOMATION_INVOKE_PATTERN, &mut pat_raw)
        };
        if hr_pat < 0 {
            return Err(format!("target UIA control does not support InvokePattern (HRESULT 0x{:08x})", hr_pat as u32));
        }
        let pat = ComPtr::new(pat_raw)
            .ok_or_else(|| "target UIA control does not expose IUIAutomationInvokePattern".to_string())?;

        pre_mutate_recheck()?;
        let hr_inv = unsafe {
            let f: unsafe extern "system" fn(*mut c_void) -> HRESULT =
                std::mem::transmute(pat.vtbl_fn(3));
            f(pat.as_ptr())
        };
        if hr_inv < 0 {
            return Err(format!("IUIAutomationInvokePattern::Invoke failed (HRESULT 0x{:08x})", hr_inv as u32));
        }

        Ok(UiaInvokeOutcome {
            element: info,
            foreground_before_hwnd: 0,
            foreground_after_hwnd: 0,
            foreground_changed: false,
            diagnostics,
            elapsed_ms: start.elapsed().as_millis() as u64,
        })
    }

    fn to_local_guid(g: &smh_windows_uia_patterns::ComGuid) -> GUID {
        GUID { data1: g.data1, data2: g.data2, data3: g.data3, data4: g.data4 }
    }

    pub fn uia_toggle_native(
        hwnd: u64,
        selector: &UiaControlSelector,
        timeout_ms: u64,
        pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
    ) -> Result<UiaToggleOutcome, String> {
        let start = Instant::now();
        let deadline = start + Duration::from_millis(timeout_ms);
        let iid = to_local_guid(&smh_windows_uia_patterns::IID_IUI_AUTOMATION_TOGGLE_PATTERN);
        let (_com, _uia, elem, info, diagnostics) = resolve_unique_element(
            hwnd, selector, smh_windows_uia_patterns::UIA_TOGGLE_PATTERN_ID, &iid, deadline,
        )?;
        if is_password_like_control(&info.role, &info.name) {
            return Err("refused uia_toggle on password-like control".to_string());
        }
        let mut is_enabled: BOOL = 0;
        let hr_en = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT =
                std::mem::transmute(elem.vtbl_fn(28));
            f(elem.as_ptr(), &mut is_enabled)
        };
        if hr_en < 0 || is_enabled == 0 {
            return Err("target UIA control is disabled or IsEnabled query failed".to_string());
        }
        let (hr_pat, pat_opt) = unsafe {
            smh_windows_uia_patterns::query_pattern_on_element(
                elem.as_ptr(),
                smh_windows_uia_patterns::UIA_TOGGLE_PATTERN_ID,
                &smh_windows_uia_patterns::IID_IUI_AUTOMATION_TOGGLE_PATTERN,
            )
        };
        if hr_pat < 0 {
            return Err(format!("target UIA control does not support TogglePattern (HRESULT 0x{:08x})", hr_pat as u32));
        }
        let pat = ComPtr::new(pat_opt.unwrap_or(ptr::null_mut()))
            .ok_or_else(|| "target UIA control does not expose IUIAutomationTogglePattern".to_string())?;
        let before = unsafe { smh_windows_uia_patterns::read_toggle_state(pat.as_ptr()) }
            .map_err(|hr| format!("pre-toggle get_CurrentToggleState failed (HRESULT 0x{:08x})", hr as u32))?;
        pre_mutate_recheck()?;
        unsafe { smh_windows_uia_patterns::invoke_toggle(pat.as_ptr()) }
            .map_err(|hr| format!("IUIAutomationTogglePattern::Toggle failed (HRESULT 0x{:08x})", hr as u32))?;
        let after = unsafe { smh_windows_uia_patterns::read_toggle_state(pat.as_ptr()) }
            .map_err(|hr| format!("post-toggle get_CurrentToggleState failed (HRESULT 0x{:08x})", hr as u32))?;
        Ok(UiaToggleOutcome {
            element: info,
            toggle_state_before: before.as_str().to_string(),
            toggle_state_after: after.as_str().to_string(),
            state_changed: before != after,
            readback_scope: "same_com_element_immediate",
            independent_verification_required: true,
            foreground_before_hwnd: 0,
            foreground_after_hwnd: 0,
            foreground_changed: false,
            diagnostics,
            elapsed_ms: start.elapsed().as_millis() as u64,
        })
    }

    pub fn uia_select_native(
        hwnd: u64,
        selector: &UiaControlSelector,
        timeout_ms: u64,
        pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
    ) -> Result<UiaSelectOutcome, String> {
        let start = Instant::now();
        let deadline = start + Duration::from_millis(timeout_ms);
        let iid = to_local_guid(&smh_windows_uia_patterns::IID_IUI_AUTOMATION_SELECTION_ITEM_PATTERN);
        let (_com, _uia, elem, info, diagnostics) = resolve_unique_element(
            hwnd, selector, smh_windows_uia_patterns::UIA_SELECTION_ITEM_PATTERN_ID, &iid, deadline,
        )?;
        if is_password_like_control(&info.role, &info.name) {
            return Err("refused uia_select on password-like control".to_string());
        }
        let mut is_enabled: BOOL = 0;
        let hr_en = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT =
                std::mem::transmute(elem.vtbl_fn(28));
            f(elem.as_ptr(), &mut is_enabled)
        };
        if hr_en < 0 || is_enabled == 0 {
            return Err("target UIA control is disabled or IsEnabled query failed".to_string());
        }
        let (hr_pat, pat_opt) = unsafe {
            smh_windows_uia_patterns::query_pattern_on_element(
                elem.as_ptr(),
                smh_windows_uia_patterns::UIA_SELECTION_ITEM_PATTERN_ID,
                &smh_windows_uia_patterns::IID_IUI_AUTOMATION_SELECTION_ITEM_PATTERN,
            )
        };
        if hr_pat < 0 {
            return Err(format!("target UIA control does not support SelectionItemPattern (HRESULT 0x{:08x})", hr_pat as u32));
        }
        let pat = ComPtr::new(pat_opt.unwrap_or(ptr::null_mut()))
            .ok_or_else(|| "target UIA control does not expose IUIAutomationSelectionItemPattern".to_string())?;
        let before = unsafe { smh_windows_uia_patterns::read_is_selected(pat.as_ptr()) }
            .map_err(|hr| format!("pre-select get_CurrentIsSelected failed (HRESULT 0x{:08x})", hr as u32))?;
        pre_mutate_recheck()?;
        unsafe { smh_windows_uia_patterns::invoke_select(pat.as_ptr()) }
            .map_err(|hr| format!("IUIAutomationSelectionItemPattern::Select failed (HRESULT 0x{:08x})", hr as u32))?;
        let after = unsafe { smh_windows_uia_patterns::read_is_selected(pat.as_ptr()) }
            .map_err(|hr| format!("post-select get_CurrentIsSelected failed (HRESULT 0x{:08x})", hr as u32))?;
        Ok(UiaSelectOutcome {
            element: info,
            is_selected_before: before,
            is_selected_after: after,
            state_changed: before != after,
            readback_scope: "same_com_element_immediate",
            independent_verification_required: true,
            foreground_before_hwnd: 0,
            foreground_after_hwnd: 0,
            foreground_changed: false,
            diagnostics,
            elapsed_ms: start.elapsed().as_millis() as u64,
        })
    }
    fn read_bstr_bounded(bstr: BSTR, max_utf8_bytes: usize) -> Result<(String, bool, usize), String> {
        if bstr.is_null() {
            return Ok((String::new(), false, 0));
        }
        let len = unsafe { SysStringLen(bstr) } as usize;
        let slice = unsafe { std::slice::from_raw_parts(bstr, len) };
        let res = decode_utf16_bounded(slice, max_utf8_bytes);
        unsafe { SysFreeString(bstr) };
        let (text, truncated) = res?;
        let lower_bound = text.len();
        Ok((text, truncated, lower_bound))
    }


    /// Reads `IUIAutomationTextPattern::get_DocumentRange` (SDK vtable slot 7) and
    /// `IUIAutomationTextRange::GetText` (SDK vtable slot 12) with strict UTF-16 unit
    /// and UTF-8 byte caps, HRESULT validation, and guaranteed BSTR cleanup.
    pub(crate) unsafe fn read_text_pattern_document_bounded(
        tp_ptr: *mut c_void,
        max_utf8_bytes: usize,
    ) -> Result<(String, bool, usize), String> {
        if tp_ptr.is_null() {
            return Err("TextPattern COM pointer was null".to_string());
        }
        let mut range_raw: *mut c_void = ptr::null_mut();
        let tp_vtbl = *(tp_ptr as *const *const *const c_void);
        let get_doc_range: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT =
            std::mem::transmute(*tp_vtbl.add(smh_windows_uia_patterns::VTBL_TEXT_PATTERN_DOCUMENT_RANGE));
        let hr_range = get_doc_range(tp_ptr, &mut range_raw);
        if hr_range < 0 {
            return Err(format!(
                "IUIAutomationTextPattern::get_DocumentRange failed (HRESULT 0x{:08x})",
                hr_range as u32
            ));
        }
        let range = ComPtr::new(range_raw)
            .ok_or_else(|| "IUIAutomationTextPattern::get_DocumentRange returned null range".to_string())?;
        let req_units = (max_utf8_bytes.saturating_add(1)).min(i32::MAX as usize) as i32;
        let mut txt_bstr: BSTR = ptr::null_mut();
        let get_text: unsafe extern "system" fn(*mut c_void, i32, *mut BSTR) -> HRESULT =
            std::mem::transmute(range.vtbl_fn(smh_windows_uia_patterns::VTBL_TEXT_RANGE_GET_TEXT));
        let hr_txt = get_text(range.as_ptr(), req_units, &mut txt_bstr);
        if hr_txt < 0 {
            if !txt_bstr.is_null() {
                SysFreeString(txt_bstr);
            }
            return Err(format!(
                "IUIAutomationTextRange::GetText failed (HRESULT 0x{:08x})",
                hr_txt as u32
            ));
        }
        let raw_units = if txt_bstr.is_null() { 0 } else { SysStringLen(txt_bstr) as usize };
        let (text, decode_trunc, lower) = read_bstr_bounded(txt_bstr, max_utf8_bytes)?;
        let truncated = decode_trunc || raw_units >= max_utf8_bytes.saturating_add(1);
        Ok((text, truncated, lower))
    }
    pub fn observe_control_value_fresh_native(
        hwnd: u64,
        selector: &UiaControlSelector,
        expected_value: &str,
        opts: &UiaSetValueObserveOpts,
    ) -> UiaValueObservation {
        let start = Instant::now();
        let deadline = start + Duration::from_millis(opts.timeout_ms);
        let (_com, _uia, elem, info, _diag) = match resolve_unique_element(
            hwnd,
            selector,
            UIA_VALUE_PATTERN_ID,
            &IID_IUI_AUTOMATION_VALUE_PATTERN,
            deadline,
        ) {
            Ok(v) => v,
            Err(e) => {
                let status = if e.contains("timed out") || Instant::now() >= deadline { "timeout" } else { "error" };
                return value_observation_error(status, expected_value, start.elapsed().as_millis() as u64, e);
            }
        };
        if is_password_like_control(&info.role, &info.name) {
            return value_observation_error("error", expected_value, start.elapsed().as_millis() as u64, "refused value observation on password-like control".to_string());
        }
        if Instant::now() >= deadline {
            return value_observation_error("timeout", expected_value, start.elapsed().as_millis() as u64, "fresh value observation timed out before reading pattern".to_string());
        }
        let mut pat_raw: *mut c_void = ptr::null_mut();
        let hr_pat = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, i32, *const GUID, *mut *mut c_void) -> HRESULT = std::mem::transmute(elem.vtbl_fn(14));
            f(elem.as_ptr(), UIA_VALUE_PATTERN_ID, &IID_IUI_AUTOMATION_VALUE_PATTERN, &mut pat_raw)
        };
        if hr_pat >= 0 {
            if let Some(pat) = ComPtr::new(pat_raw) {
                let mut val_bstr: BSTR = ptr::null_mut();
                let hr_val = unsafe {
                    let f: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT = std::mem::transmute(pat.vtbl_fn(4));
                    f(pat.as_ptr(), &mut val_bstr)
                };
                if hr_val >= 0 {
                    match read_bstr_bounded(val_bstr, MAX_OBSERVE_VALUE_UTF8_BYTES) {
                        Ok((text, truncated, lower)) => {
                            return build_value_observation(
                                "value_pattern",
                                if truncated { None } else { Some(&text) },
                                truncated,
                                if truncated { Some(format!("value exceeded {} UTF-8 byte cap", MAX_OBSERVE_VALUE_UTF8_BYTES)) } else { None },
                                if truncated { Some(lower) } else { None },
                                expected_value,
                                start.elapsed().as_millis() as u64,
                            );
                        }
                        Err(e) => return value_observation_error("error", expected_value, start.elapsed().as_millis() as u64, e),
                    }
                }
            }
        }
        let mut text_pat_raw: *mut c_void = ptr::null_mut();
        let hr_tp = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, i32, *const GUID, *mut *mut c_void) -> HRESULT = std::mem::transmute(elem.vtbl_fn(14));
            f(elem.as_ptr(), UIA_TEXT_PATTERN_ID, &IID_IUI_AUTOMATION_TEXT_PATTERN, &mut text_pat_raw)
        };
        if hr_tp >= 0 {
            if let Some(tp) = ComPtr::new(text_pat_raw) {
                match unsafe { read_text_pattern_document_bounded(tp.as_ptr(), MAX_OBSERVE_VALUE_UTF8_BYTES) } {
                    Ok((text, truncated, lower)) => {
                        return build_value_observation(
                            "text_pattern",
                            if truncated { None } else { Some(&text) },
                            truncated,
                            if truncated { Some(format!("text exceeded {} byte/unit cap", MAX_OBSERVE_VALUE_UTF8_BYTES)) } else { None },
                            if truncated { Some(lower) } else { None },
                            expected_value,
                            start.elapsed().as_millis() as u64,
                        );
                    }
                    Err(e) => return value_observation_error("error", expected_value, start.elapsed().as_millis() as u64, e),
                }
            }
        }
        value_observation_error("error", expected_value, start.elapsed().as_millis() as u64, "fresh observation could not read ValuePattern or TextPattern".to_string())
    }
    pub fn observe_window_summary_fresh_native(
        hwnd: u64,
        opts: &UiaInvokeObserveOpts,
    ) -> UiaWindowObservation {
        let start = Instant::now();
        let deadline = start + Duration::from_millis(opts.timeout_ms);
        let filtered = opts.has_filters();

        let hr_init = unsafe { CoInitializeEx(ptr::null_mut(), COINIT_MULTITHREADED) };
        if hr_init < 0 && hr_init != RPC_E_CHANGED_MODE {
            return window_observation_error("error", filtered, start.elapsed().as_millis() as u64, format!("CoInitializeEx failed (HRESULT 0x{:08x})", hr_init as u32));
        }
        let _com = ComGuard(hr_init >= 0);

        let mut uia_raw: *mut c_void = ptr::null_mut();
        let hr_inst = unsafe { CoCreateInstance(&CLSID_CUI_AUTOMATION, ptr::null_mut(), CLSCTX_INPROC_SERVER, &IID_IUI_AUTOMATION, &mut uia_raw) };
        let uia = match (hr_inst >= 0, ComPtr::new(uia_raw)) {
            (true, Some(p)) => p,
            _ => return window_observation_error("error", filtered, start.elapsed().as_millis() as u64, format!("CoCreateInstance failed (HRESULT 0x{:08x})", hr_inst as u32)),
        };

        let mut root_raw: *mut c_void = ptr::null_mut();
        let hr_root = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, HWND, *mut *mut c_void) -> HRESULT = std::mem::transmute(uia.vtbl_fn(6));
            f(uia.as_ptr(), hwnd as usize as HWND, &mut root_raw)
        };
        let root = match (hr_root >= 0, ComPtr::new(root_raw)) {
            (true, Some(p)) => p,
            _ => return window_observation_error("error", filtered, start.elapsed().as_millis() as u64, format!("ElementFromHandle failed (HRESULT 0x{:08x})", hr_root as u32)),
        };

        let mut cond_raw: *mut c_void = ptr::null_mut();
        let hr_cond = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT = std::mem::transmute(uia.vtbl_fn(21));
            f(uia.as_ptr(), &mut cond_raw)
        };
        let cond = match (hr_cond >= 0, ComPtr::new(cond_raw)) {
            (true, Some(p)) => p,
            _ => return window_observation_error("error", filtered, start.elapsed().as_millis() as u64, format!("CreateTrueCondition failed (HRESULT 0x{:08x})", hr_cond as u32)),
        };

        let mut arr_raw: *mut c_void = ptr::null_mut();
        let hr_find = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, i32, *mut c_void, *mut *mut c_void) -> HRESULT = std::mem::transmute(root.vtbl_fn(6));
            f(root.as_ptr(), TREE_SCOPE_DESCENDANTS, cond.as_ptr(), &mut arr_raw)
        };
        let arr = match (hr_find >= 0, ComPtr::new(arr_raw)) {
            (true, Some(p)) => p,
            _ => return window_observation_error("error", filtered, start.elapsed().as_millis() as u64, format!("FindAll failed (HRESULT 0x{:08x})", hr_find as u32)),
        };

        let mut len: i32 = 0;
        let hr_len = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT = std::mem::transmute(arr.vtbl_fn(3));
            f(arr.as_ptr(), &mut len)
        };
        if hr_len < 0 || len < 0 {
            return window_observation_error("error", filtered, start.elapsed().as_millis() as u64, format!("get_Length failed (HRESULT 0x{:08x})", hr_len as u32));
        }

        let name_needle = opts.name_contains.as_deref().map(|v| v.to_lowercase());
        let mut nodes = Vec::new();
        let mut visited_nodes = 0usize;
        let mut omitted_password_nodes = 0usize;
        let mut used_chars = 0usize;
        let mut truncated_by_nodes = false;
        let mut truncated_by_chars = false;
        let mut timed_out = false;

        for idx in 0..len {
            if Instant::now() >= deadline {
                timed_out = true;
                break;
            }
            let mut elem_raw: *mut c_void = ptr::null_mut();
            let hr_el = unsafe {
                let f: unsafe extern "system" fn(*mut c_void, i32, *mut *mut c_void) -> HRESULT = std::mem::transmute(arr.vtbl_fn(4));
                f(arr.as_ptr(), idx, &mut elem_raw)
            };
            if hr_el < 0 { continue; }
            let Some(elem) = ComPtr::new(elem_raw) else { continue };
            visited_nodes += 1;

            let mut is_off: BOOL = 1;
            let hr_off = unsafe {
                let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT = std::mem::transmute(elem.vtbl_fn(smh_windows_uia_patterns::VTBL_ELEM_CURRENT_IS_OFFSCREEN));
                f(elem.as_ptr(), &mut is_off)
            };
            if is_offscreen_probe_hidden(hr_off, is_off) { continue; }

            let mut is_pw: BOOL = 1;
            let hr_pw = unsafe {
                let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT = std::mem::transmute(elem.vtbl_fn(smh_windows_uia_patterns::VTBL_ELEM_CURRENT_IS_PASSWORD));
                f(elem.as_ptr(), &mut is_pw)
            };
            if is_password_probe_redacted(hr_pw, is_pw) {
                omitted_password_nodes += 1;
                continue;
            }

            let mut ct: i32 = 0;
            let _ = unsafe {
                let f: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT = std::mem::transmute(elem.vtbl_fn(21));
                f(elem.as_ptr(), &mut ct)
            };
            let role = control_type_name(ct);
            if !role_matches_observe_filter(role, opts) { continue; }

            let mut name_bstr: BSTR = ptr::null_mut();
            let hr_name = unsafe {
                let f: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT = std::mem::transmute(elem.vtbl_fn(23));
                f(elem.as_ptr(), &mut name_bstr)
            };
            let name_raw = if hr_name >= 0 { bstr_to_string_and_free(name_bstr) } else { String::new() };
            let name_trimmed = name_raw.trim();
            if is_password_like_control(role, name_trimmed) {
                omitted_password_nodes += 1;
                continue;
            }
            if let Some(ref needle) = name_needle {
                if !name_trimmed.to_lowercase().contains(needle) { continue; }
            }

            let mut is_en: BOOL = 0;
            let hr_en = unsafe {
                let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT = std::mem::transmute(elem.vtbl_fn(28));
                f(elem.as_ptr(), &mut is_en)
            };
            let is_enabled = hr_en >= 0 && is_en != 0;

            let mut val_preview: Option<String> = None;
            let mut pat_raw: *mut c_void = ptr::null_mut();
            let hr_pat = unsafe {
                let f: unsafe extern "system" fn(*mut c_void, i32, *const GUID, *mut *mut c_void) -> HRESULT = std::mem::transmute(elem.vtbl_fn(14));
                f(elem.as_ptr(), UIA_VALUE_PATTERN_ID, &IID_IUI_AUTOMATION_VALUE_PATTERN, &mut pat_raw)
            };
            if hr_pat >= 0 {
                if let Some(pat) = ComPtr::new(pat_raw) {
                    let mut vb: BSTR = ptr::null_mut();
                    let hr_v = unsafe {
                        let f: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT = std::mem::transmute(pat.vtbl_fn(4));
                        f(pat.as_ptr(), &mut vb)
                    };
                    if hr_v >= 0 {
                        let v = bstr_to_string_and_free(vb);
                        let vt = v.trim();
                        if !vt.is_empty() {
                            val_preview = Some(truncate_diag_label(vt, 160));
                        }
                    }
                }
            }

            if name_trimmed.is_empty() && val_preview.is_none() { continue; }
            if nodes.len() >= opts.max_nodes {
                truncated_by_nodes = true;
                break;
            }
            let name_opt = if name_trimmed.is_empty() { None } else { Some(truncate_diag_label(name_trimmed, 160)) };
            let add_chars = name_opt.as_deref().map(|v| v.chars().count()).unwrap_or(0)
                + val_preview.as_deref().map(|v| v.chars().count()).unwrap_or(0);
            if used_chars + add_chars > opts.max_chars && !nodes.is_empty() {
                truncated_by_chars = true;
                break;
            }
            used_chars += add_chars;
            nodes.push(UiaObservedNode {
                role: role.to_string(),
                name: name_opt,
                value_preview: val_preview,
                is_enabled,
            });
        }

        let complete = !timed_out && !truncated_by_nodes && !truncated_by_chars;
        let status = if timed_out && nodes.is_empty() {
            "timeout"
        } else if complete {
            "ok"
        } else {
            "partial"
        };
        UiaWindowObservation {
            mode: "window_summary",
            fresh_uia_session: true,
            status,
            filtered,
            complete,
            truncated_by_nodes,
            truncated_by_chars,
            timed_out,
            visited_nodes,
            emitted_nodes: nodes.len(),
            omitted_password_nodes,
            elapsed_ms: start.elapsed().as_millis() as u64,
            nodes,
            error: None,
        }
    }

    pub fn uia_expand_collapse_native(
        hwnd: u64,
        selector: &UiaControlSelector,
        action: &str,
        timeout_ms: u64,
        pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
    ) -> Result<UiaExpandCollapseOutcome, String> {
        let start = Instant::now();
        let deadline = start + Duration::from_millis(timeout_ms);
        let iid = to_local_guid(&smh_windows_uia_patterns::IID_IUI_AUTOMATION_EXPAND_COLLAPSE_PATTERN);
        let (_com, _uia, elem, info, diagnostics) = resolve_unique_element(
            hwnd, selector, smh_windows_uia_patterns::UIA_EXPAND_COLLAPSE_PATTERN_ID, &iid, deadline,
        )?;
        if is_password_like_control(&info.role, &info.name) {
            return Err("refused uia_expand_collapse on password-like control".to_string());
        }
        let mut is_enabled: BOOL = 0;
        let hr_en = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT =
                std::mem::transmute(elem.vtbl_fn(28));
            f(elem.as_ptr(), &mut is_enabled)
        };
        if hr_en < 0 || is_enabled == 0 {
            return Err("target UIA control is disabled or IsEnabled query failed".to_string());
        }
        let (hr_pat, pat_opt) = unsafe {
            smh_windows_uia_patterns::query_pattern_on_element(
                elem.as_ptr(),
                smh_windows_uia_patterns::UIA_EXPAND_COLLAPSE_PATTERN_ID,
                &smh_windows_uia_patterns::IID_IUI_AUTOMATION_EXPAND_COLLAPSE_PATTERN,
            )
        };
        if hr_pat < 0 {
            return Err(format!("target UIA control does not support ExpandCollapsePattern (HRESULT 0x{:08x})", hr_pat as u32));
        }
        let pat = ComPtr::new(pat_opt.unwrap_or(ptr::null_mut()))
            .ok_or_else(|| "target UIA control does not expose IUIAutomationExpandCollapsePattern".to_string())?;
        let before = unsafe { smh_windows_uia_patterns::read_expand_collapse_state(pat.as_ptr()) }
            .map_err(|hr| format!("pre-action get_CurrentExpandCollapseState failed (HRESULT 0x{:08x})", hr as u32))?;
        if before == smh_windows_uia_patterns::ExpandCollapseState::LeafNode {
            return Err("target UIA control is in leaf_node state and cannot be expanded or collapsed".to_string());
        }
        pre_mutate_recheck()?;
        let act_res = match action {
            "expand" => unsafe { smh_windows_uia_patterns::invoke_expand(pat.as_ptr()) },
            "collapse" => unsafe { smh_windows_uia_patterns::invoke_collapse(pat.as_ptr()) },
            other => return Err(format!("unsupported expand/collapse action '{other}'")),
        };
        act_res.map_err(|hr| format!("IUIAutomationExpandCollapsePattern::{action} failed (HRESULT 0x{:08x})", hr as u32))?;
        let (state_after, state_changed, post_read_error) = match unsafe { smh_windows_uia_patterns::read_expand_collapse_state(pat.as_ptr()) } {
            Ok(after) => (Some(after.as_str().to_string()), Some(before != after), None),
            Err(hr) => (None, None, Some(format!("post-action get_CurrentExpandCollapseState failed (HRESULT 0x{:08x})", hr as u32))),
        };
        Ok(UiaExpandCollapseOutcome {
            element: info,
            requested_action: action.to_string(),
            state_before: before.as_str().to_string(),
            state_after,
            state_changed,
            post_read_error,
            readback_scope: "same_com_element_immediate",
            independent_verification_required: true,
            foreground_before_hwnd: 0,
            foreground_after_hwnd: 0,
            foreground_changed: false,
            diagnostics,
            elapsed_ms: start.elapsed().as_millis() as u64,
        })
    }

    pub fn uia_scroll_native(
        hwnd: u64,
        selector: &UiaControlSelector,
        horizontal: smh_windows_uia_patterns::ScrollAmount,
        vertical: smh_windows_uia_patterns::ScrollAmount,
        timeout_ms: u64,
        pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
    ) -> Result<UiaScrollOutcome, String> {
        let start = Instant::now();
        let deadline = start + Duration::from_millis(timeout_ms);
        let iid = to_local_guid(&smh_windows_uia_patterns::IID_IUI_AUTOMATION_SCROLL_PATTERN);
        let (_com, _uia, elem, info, diagnostics) = resolve_unique_element(
            hwnd, selector, smh_windows_uia_patterns::UIA_SCROLL_PATTERN_ID, &iid, deadline,
        )?;
        if is_password_like_control(&info.role, &info.name) {
            return Err("refused uia_scroll on password-like control".to_string());
        }
        let mut is_enabled: BOOL = 0;
        let hr_en = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT =
                std::mem::transmute(elem.vtbl_fn(28));
            f(elem.as_ptr(), &mut is_enabled)
        };
        if hr_en < 0 || is_enabled == 0 {
            return Err("target UIA control is disabled or IsEnabled query failed".to_string());
        }
        let (hr_pat, pat_opt) = unsafe {
            smh_windows_uia_patterns::query_pattern_on_element(
                elem.as_ptr(),
                smh_windows_uia_patterns::UIA_SCROLL_PATTERN_ID,
                &smh_windows_uia_patterns::IID_IUI_AUTOMATION_SCROLL_PATTERN,
            )
        };
        if hr_pat < 0 {
            return Err(format!("target UIA control does not support ScrollPattern (HRESULT 0x{:08x})", hr_pat as u32));
        }
        let pat = ComPtr::new(pat_opt.unwrap_or(ptr::null_mut()))
            .ok_or_else(|| "target UIA control does not expose IUIAutomationScrollPattern".to_string())?;
        let before = unsafe { smh_windows_uia_patterns::read_scroll_state(pat.as_ptr()) }
            .map_err(|hr| format!("pre-scroll ScrollPattern state read failed (HRESULT 0x{:08x})", hr as u32))?;
        if horizontal != smh_windows_uia_patterns::ScrollAmount::NoAmount && !before.horizontally_scrollable {
            return Err("target UIA control is not horizontally scrollable".to_string());
        }
        if vertical != smh_windows_uia_patterns::ScrollAmount::NoAmount && !before.vertically_scrollable {
            return Err("target UIA control is not vertically scrollable".to_string());
        }
        pre_mutate_recheck()?;
        unsafe { smh_windows_uia_patterns::invoke_scroll(pat.as_ptr(), horizontal, vertical) }
            .map_err(|hr| format!("IUIAutomationScrollPattern::Scroll failed (HRESULT 0x{:08x})", hr as u32))?;
        let (state_after, state_changed, post_read_error) = match unsafe { smh_windows_uia_patterns::read_scroll_state(pat.as_ptr()) } {
            Ok(after) => {
                let changed = before.horizontal_scroll_percent != after.horizontal_scroll_percent
                    || before.vertical_scroll_percent != after.vertical_scroll_percent;
                (Some(UiaScrollState::from(after)), Some(changed), None)
            }
            Err(hr) => (None, None, Some(format!("post-scroll ScrollPattern state read failed (HRESULT 0x{:08x})", hr as u32))),
        };
        Ok(UiaScrollOutcome {
            element: info,
            horizontal_amount: horizontal.as_str().to_string(),
            vertical_amount: vertical.as_str().to_string(),
            state_before: UiaScrollState::from(before),
            state_after,
            state_changed,
            post_read_error,
            readback_scope: "same_com_element_immediate",
            independent_verification_required: true,
            foreground_before_hwnd: 0,
            foreground_after_hwnd: 0,
            foreground_changed: false,
            diagnostics,
            elapsed_ms: start.elapsed().as_millis() as u64,
        })
    }
    pub fn uia_scroll_into_view_native(
        hwnd: u64,
        selector: &UiaControlSelector,
        timeout_ms: u64,
        pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
    ) -> Result<UiaScrollIntoViewOutcome, String> {
        let start = Instant::now();
        let deadline = start + Duration::from_millis(timeout_ms);
        let iid = to_local_guid(&smh_windows_uia_patterns::IID_IUI_AUTOMATION_SCROLL_ITEM_PATTERN);
        let (_com, _uia, elem, info, diagnostics) = resolve_unique_element_with_opts(
            hwnd, selector, smh_windows_uia_patterns::UIA_SCROLL_ITEM_PATTERN_ID, &iid, deadline, true,
        )?;
        if is_password_like_control(&info.role, &info.name) {
            return Err("refused uia_scroll_into_view on password-like control".to_string());
        }
        let mut is_enabled: BOOL = 0;
        let hr_en = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT =
                std::mem::transmute(elem.vtbl_fn(28));
            f(elem.as_ptr(), &mut is_enabled)
        };
        if hr_en < 0 || is_enabled == 0 {
            return Err("target UIA control is disabled or IsEnabled query failed".to_string());
        }
        let mut off_before: BOOL = 1;
        let hr_off_b = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT =
                std::mem::transmute(elem.vtbl_fn(smh_windows_uia_patterns::VTBL_ELEM_CURRENT_IS_OFFSCREEN));
            f(elem.as_ptr(), &mut off_before)
        };
        if hr_off_b < 0 {
            return Err(format!("pre-scroll_into_view get_CurrentIsOffscreen failed (HRESULT 0x{:08x})", hr_off_b as u32));
        }
        let is_offscreen_before = off_before != 0;
        let bounds_before_px = info.bounds_px;
        let (hr_pat, pat_opt) = unsafe {
            smh_windows_uia_patterns::query_pattern_on_element(
                elem.as_ptr(),
                smh_windows_uia_patterns::UIA_SCROLL_ITEM_PATTERN_ID,
                &smh_windows_uia_patterns::IID_IUI_AUTOMATION_SCROLL_ITEM_PATTERN,
            )
        };
        if hr_pat < 0 {
            return Err(format!("target UIA control does not support ScrollItemPattern (HRESULT 0x{:08x})", hr_pat as u32));
        }
        let pat = ComPtr::new(pat_opt.unwrap_or(ptr::null_mut()))
            .ok_or_else(|| "target UIA control does not expose IUIAutomationScrollItemPattern".to_string())?;
        pre_mutate_recheck()?;
        unsafe { smh_windows_uia_patterns::invoke_scroll_into_view(pat.as_ptr()) }
            .map_err(|hr| format!("IUIAutomationScrollItemPattern::ScrollIntoView failed (HRESULT 0x{:08x})", hr as u32))?;
        let mut off_after: BOOL = 1;
        let hr_off_a = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT =
                std::mem::transmute(elem.vtbl_fn(smh_windows_uia_patterns::VTBL_ELEM_CURRENT_IS_OFFSCREEN));
            f(elem.as_ptr(), &mut off_after)
        };
        let mut rect_a = RECT::default();
        let hr_rect_a = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut RECT) -> HRESULT =
                std::mem::transmute(elem.vtbl_fn(43));
            f(elem.as_ptr(), &mut rect_a)
        };
        let (is_offscreen_after, bounds_after_px, visibility_or_bounds_changed, post_read_error) =
            if hr_off_a >= 0 && hr_rect_a >= 0 {
                let oa = off_after != 0;
                let ba = RectPx {
                    x: rect_a.left,
                    y: rect_a.top,
                    width: rect_a.right.saturating_sub(rect_a.left).max(0) as u32,
                    height: rect_a.bottom.saturating_sub(rect_a.top).max(0) as u32,
                };
                (Some(oa), Some(ba), Some(oa != is_offscreen_before || ba != bounds_before_px), None)
            } else {
                (None, None, None, Some(format!("post-scroll_into_view readback failed (offscreen_hr=0x{:08x}, bounds_hr=0x{:08x})", hr_off_a as u32, hr_rect_a as u32)))
            };
        Ok(UiaScrollIntoViewOutcome {
            element: info,
            is_offscreen_before,
            is_offscreen_after,
            bounds_before_px,
            bounds_after_px,
            visibility_or_bounds_changed,
            post_read_error,
            readback_scope: "same_com_element_immediate",
            independent_verification_required: true,
            foreground_before_hwnd: 0,
            foreground_after_hwnd: 0,
            foreground_changed: false,
            diagnostics,
            elapsed_ms: start.elapsed().as_millis() as u64,
        })
    }

    pub fn uia_set_range_value_native(
        hwnd: u64,
        selector: &UiaControlSelector,
        target_value: f64,
        timeout_ms: u64,
        pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
    ) -> Result<UiaSetRangeValueOutcome, String> {
        if !target_value.is_finite() {
            return Err("target range value must be a finite number".to_string());
        }
        let start = Instant::now();
        let deadline = start + Duration::from_millis(timeout_ms);
        let iid = to_local_guid(&smh_windows_uia_patterns::IID_IUI_AUTOMATION_RANGE_VALUE_PATTERN);
        let (_com, _uia, elem, info, diagnostics) = resolve_unique_element(
            hwnd, selector, smh_windows_uia_patterns::UIA_RANGE_VALUE_PATTERN_ID, &iid, deadline,
        )?;
        if is_password_like_control(&info.role, &info.name) {
            return Err("refused uia_set_range_value on password-like control".to_string());
        }
        let mut is_enabled: BOOL = 0;
        let hr_en = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT =
                std::mem::transmute(elem.vtbl_fn(28));
            f(elem.as_ptr(), &mut is_enabled)
        };
        if hr_en < 0 || is_enabled == 0 {
            return Err("target UIA control is disabled or IsEnabled query failed".to_string());
        }
        let (hr_pat, pat_opt) = unsafe {
            smh_windows_uia_patterns::query_pattern_on_element(
                elem.as_ptr(),
                smh_windows_uia_patterns::UIA_RANGE_VALUE_PATTERN_ID,
                &smh_windows_uia_patterns::IID_IUI_AUTOMATION_RANGE_VALUE_PATTERN,
            )
        };
        if hr_pat < 0 {
            return Err(format!("target UIA control does not support RangeValuePattern (HRESULT 0x{:08x})", hr_pat as u32));
        }
        let pat = ComPtr::new(pat_opt.unwrap_or(ptr::null_mut()))
            .ok_or_else(|| "target UIA control does not expose IUIAutomationRangeValuePattern".to_string())?;
        let before = unsafe { smh_windows_uia_patterns::read_range_value_state(pat.as_ptr()) }
            .map_err(|hr| format!("pre-set RangeValuePattern state read failed (HRESULT 0x{:08x})", hr as u32))?;
        smh_windows_uia_patterns::validate_range_value_set(target_value, &before)?;
        pre_mutate_recheck()?;
        unsafe { smh_windows_uia_patterns::invoke_set_range_value(pat.as_ptr(), target_value) }
            .map_err(|hr| format!("IUIAutomationRangeValuePattern::SetValue failed (HRESULT 0x{:08x})", hr as u32))?;
        let (state_after, value_changed, matches_target, post_read_error) = match unsafe { smh_windows_uia_patterns::read_range_value_state(pat.as_ptr()) } {
            Ok(after) => {
                let changed = (after.value - before.value).abs() > f64::EPSILON;
                let matches = (after.value - target_value).abs() <= 1e-9;
                (Some(UiaRangeValueState::from(after)), Some(changed), Some(matches), None)
            }
            Err(hr) => (None, None, None, Some(format!("post-set RangeValuePattern state read failed (HRESULT 0x{:08x})", hr as u32))),
        };
        Ok(UiaSetRangeValueOutcome {
            element: info,
            target_value,
            state_before: UiaRangeValueState::from(before),
            state_after,
            value_changed,
            matches_target,
            post_read_error,
            readback_scope: "same_com_element_immediate",
            independent_verification_required: true,
            foreground_before_hwnd: 0,
            foreground_after_hwnd: 0,
            foreground_changed: false,
            diagnostics,
            elapsed_ms: start.elapsed().as_millis() as u64,
        })
    }

    pub fn uia_realize_item_native(
        hwnd: u64,
        container_selector: &UiaControlSelector,
        item_selector: &UiaControlSelector,
        timeout_ms: u64,
        pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
    ) -> Result<UiaRealizeItemOutcome, String> {
        let start = Instant::now();
        let deadline = start + Duration::from_millis(timeout_ms);
        let (prop_id, prop_val) = if let Some(ref aid) = item_selector.automation_id {
            (smh_windows_uia_patterns::UIA_AUTOMATION_ID_PROPERTY_ID, aid.as_str())
        } else if let Some(ref name) = item_selector.name {
            (smh_windows_uia_patterns::UIA_NAME_PROPERTY_ID, name.as_str())
        } else {
            return Err("uia_realize_item requires exact selector.name or selector.automation_id".to_string());
        };
        let ic_iid = to_local_guid(&smh_windows_uia_patterns::IID_IUI_AUTOMATION_ITEM_CONTAINER_PATTERN);
        let (_com, _uia, container_elem, container_info, diagnostics) = resolve_unique_element_with_opts(
            hwnd, container_selector, smh_windows_uia_patterns::UIA_ITEM_CONTAINER_PATTERN_ID, &ic_iid, deadline, false,
        )?;
        let (hr_ic, ic_pat_opt) = unsafe {
            smh_windows_uia_patterns::query_pattern_on_element(
                container_elem.as_ptr(),
                smh_windows_uia_patterns::UIA_ITEM_CONTAINER_PATTERN_ID,
                &smh_windows_uia_patterns::IID_IUI_AUTOMATION_ITEM_CONTAINER_PATTERN,
            )
        };
        if hr_ic < 0 {
            return Err(format!("container does not support ItemContainerPattern (HRESULT 0x{:08x})", hr_ic as u32));
        }
        let ic_pat = ComPtr::new(ic_pat_opt.unwrap_or(ptr::null_mut()))
            .ok_or_else(|| "container does not expose IUIAutomationItemContainerPattern".to_string())?;
        let first_raw = unsafe {
            smh_windows_uia_patterns::find_item_by_string_property(ic_pat.as_ptr(), ptr::null_mut(), prop_id, prop_val)
        }
        .map_err(|hr| format!("ItemContainerPattern::FindItemByProperty failed (HRESULT 0x{:08x})", hr as u32))?
        .ok_or_else(|| "virtualized item not found in ItemContainer".to_string())?;
        let first = ComPtr::new(first_raw)
            .ok_or_else(|| "ItemContainerPattern::FindItemByProperty returned null element".to_string())?;

        if let Ok(Some(second_raw)) = unsafe {
            smh_windows_uia_patterns::find_item_by_string_property(ic_pat.as_ptr(), first.as_ptr(), prop_id, prop_val)
        } {
            unsafe { smh_windows_uia_patterns::release_com_ptr(second_raw) };
            return Err("ambiguous virtualized item in ItemContainer: multiple items matched selector".to_string());
        }

        let (hr_vi, vi_pat_opt) = unsafe {
            smh_windows_uia_patterns::query_pattern_on_element(
                first.as_ptr(),
                smh_windows_uia_patterns::UIA_VIRTUALIZED_ITEM_PATTERN_ID,
                &smh_windows_uia_patterns::IID_IUI_AUTOMATION_VIRTUALIZED_ITEM_PATTERN,
            )
        };
        let supports_virtualized_item_pattern = hr_vi >= 0 && vi_pat_opt.is_some();
        let mut is_pw: BOOL = 1;
        let hr_pw = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT = std::mem::transmute(first.vtbl_fn(35));
            f(first.as_ptr(), &mut is_pw)
        };
        if smh_windows_uia_patterns::is_virtualized_placeholder_pw_redacted(
            hr_pw,
            is_pw,
            supports_virtualized_item_pattern,
        ) {
            if let Some(vp_raw) = vi_pat_opt {
                unsafe { smh_windows_uia_patterns::release_com_ptr(vp_raw) };
            }
            return Err("refused uia_realize_item on password or protected control".to_string());
        }

        let mut ct: i32 = 0;
        let hr_ct = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT = std::mem::transmute(first.vtbl_fn(21));
            f(first.as_ptr(), &mut ct)
        };
        let role = if hr_ct >= 0 { control_type_name(ct).to_string() } else { "Custom".to_string() };
        let mut name_bstr: BSTR = ptr::null_mut();
        let hr_name = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT = std::mem::transmute(first.vtbl_fn(23));
            f(first.as_ptr(), &mut name_bstr)
        };
        let name = if hr_name >= 0 && !name_bstr.is_null() { bstr_to_string_and_free(name_bstr) } else { String::new() };
        let mut aid_bstr: BSTR = ptr::null_mut();
        let hr_aid = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT = std::mem::transmute(first.vtbl_fn(29));
            f(first.as_ptr(), &mut aid_bstr)
        };
        let automation_id = if hr_aid >= 0 && !aid_bstr.is_null() { bstr_to_string_and_free(aid_bstr) } else { String::new() };
        if is_password_like_control(&role, &name) {
            if let Some(vp_raw) = vi_pat_opt {
                unsafe { smh_windows_uia_patterns::release_com_ptr(vp_raw) };
            }
            return Err("refused uia_realize_item on password-like control".to_string());
        }

        let (already_materialized, realized) = if hr_vi >= 0 {
            if let Some(vp_raw) = vi_pat_opt {
                let vp = ComPtr::new(vp_raw).ok_or_else(|| "VirtualizedItemPattern returned null".to_string())?;
                pre_mutate_recheck()?;
                unsafe { smh_windows_uia_patterns::invoke_realize_virtualized_item(vp.as_ptr()) }
                    .map_err(|hr| format!("IUIAutomationVirtualizedItemPattern::Realize failed (HRESULT 0x{:08x})", hr as u32))?;
                let mut is_pw_after: BOOL = 1;
                let hr_pw_after = unsafe {
                    let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT = std::mem::transmute(first.vtbl_fn(35));
                    f(first.as_ptr(), &mut is_pw_after)
                };
                if hr_pw_after < 0 || is_pw_after != 0 {
                    return Err("refused uia_realize_item output: realized element is password or protected".to_string());
                }
                (false, true)
            } else { (true, false) }
        } else { (true, false) };

        let mut off_after: BOOL = 1;
        let hr_off_a = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT =
                std::mem::transmute(first.vtbl_fn(smh_windows_uia_patterns::VTBL_ELEM_CURRENT_IS_OFFSCREEN));
            f(first.as_ptr(), &mut off_after)
        };
        let is_offscreen_after = if hr_off_a >= 0 { Some(off_after != 0) } else { None };
        let mut rect_a = RECT::default();
        let hr_rect_a = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut RECT) -> HRESULT = std::mem::transmute(first.vtbl_fn(43));
            f(first.as_ptr(), &mut rect_a)
        };
        let bounds_after_px = if hr_rect_a >= 0 && rect_a.right > rect_a.left && rect_a.bottom > rect_a.top {
            Some(RectPx {
                x: rect_a.left, y: rect_a.top,
                width: (rect_a.right - rect_a.left) as u32,
                height: (rect_a.bottom - rect_a.top) as u32,
            })
        } else { None };
        let (_hr_si, si_pat_opt) = unsafe {
            smh_windows_uia_patterns::query_pattern_on_element(
                first.as_ptr(),
                smh_windows_uia_patterns::UIA_SCROLL_ITEM_PATTERN_ID,
                &smh_windows_uia_patterns::IID_IUI_AUTOMATION_SCROLL_ITEM_PATTERN,
            )
        };
        let supports_scroll_item_after = if let Some(p) = si_pat_opt {
            unsafe { smh_windows_uia_patterns::release_com_ptr(p) };
            true
        } else { false };

        let elem_info = UiaElementInfo {
            role, name, automation_id,
            bounds_px: bounds_after_px.unwrap_or(RectPx { x: 0, y: 0, width: 0, height: 0 }),
        };
        Ok(UiaRealizeItemOutcome {
            container: container_info, element: elem_info,
            already_materialized, realized, supports_scroll_item_after,
            is_offscreen_after, bounds_after_px,
            readback_scope: "same_com_element_immediate",
            independent_verification_required: true,
            foreground_before_hwnd: 0, foreground_after_hwnd: 0, foreground_changed: false,
            diagnostics, elapsed_ms: start.elapsed().as_millis() as u64,
        })
    }
    #[cfg(test)]
    mod auto_set_focus_tests {
        use super::require_auto_set_focus_disabled;
        use std::cell::Cell;

        #[test]
        fn disables_and_checks_readback_before_resolution() {
            let set = Cell::new(false);
            assert!(require_auto_set_focus_disabled(
                || { set.set(true); Ok(()) },
                || { assert!(set.get()); Ok(false) },
            ).is_ok());
        }

        #[test]
        fn fails_closed_on_set_error_and_does_not_read() {
            assert!(require_auto_set_focus_disabled(
                || Err("set failed".to_string()),
                || panic!("readback attempted after failure"),
            ).is_err());
        }

        #[test]
        fn fails_closed_on_read_error_or_true() {
            assert!(require_auto_set_focus_disabled(
                || Ok(()), || Err("read failed".to_string()),
            ).is_err());
            assert!(require_auto_set_focus_disabled(|| Ok(()), || Ok(true)).is_err());
        }
    }
}

#[cfg(windows)]
pub use win_uia::{
    observe_control_value_fresh_native, observe_window_summary_fresh_native,
    uia_expand_collapse_native, uia_invoke_native, uia_realize_item_native,
    uia_scroll_into_view_native, uia_scroll_native, uia_select_native,
    uia_set_range_value_native, uia_set_value_native, uia_toggle_native,
};

#[cfg(all(test, windows))]
#[allow(clippy::upper_case_acronyms)]
mod text_pattern_vtable_tests {
    use super::win_uia::read_text_pattern_document_bounded;
    use std::ffi::c_void;
    use std::ptr;
    type BSTR = *mut u16;
    type HRESULT = i32;
    #[link(name = "oleaut32")]
    extern "system" {
        fn SysAllocStringLen(str_in: *const u16, ui: u32) -> BSTR;
    }

    #[repr(C)]
    struct FakeRange {
        vtbl: *const *const c_void,
        hr: HRESULT,
        text: Option<String>,
        released: bool,
    }

    #[repr(C)]
    struct FakeTextPattern {
        vtbl: *const *const c_void,
        hr: HRESULT,
        range_ptr: *mut c_void,
    }

    unsafe extern "system" fn wrong_slot_panic() -> HRESULT {
        panic!("wrong COM vtable slot called!");
    }

    unsafe extern "system" fn fake_release(this: *mut c_void) -> u32 {
        let r = &mut *(this as *mut FakeRange);
        r.released = true;
        0
    }

    unsafe extern "system" fn fake_get_doc_range(
        this: *mut c_void,
        out_range: *mut *mut c_void,
    ) -> HRESULT {
        let tp = &*(this as *const FakeTextPattern);
        if tp.hr < 0 {
            return tp.hr;
        }
        *out_range = tp.range_ptr;
        0
    }

    unsafe extern "system" fn fake_get_text(
        this: *mut c_void,
        max_len: i32,
        out_bstr: *mut BSTR,
    ) -> HRESULT {
        let r = &*(this as *const FakeRange);
        if r.hr < 0 {
            return r.hr;
        }
        if let Some(ref s) = r.text {
            let units: Vec<u16> = s.encode_utf16().take(max_len.max(0) as usize).collect();
            *out_bstr = SysAllocStringLen(units.as_ptr(), units.len() as u32);
        } else {
            *out_bstr = ptr::null_mut();
        }
        0
    }

    #[test]
    fn text_pattern_uses_sdk_slots_7_and_12_and_enforces_caps() {
        let mut range_vtbl: [*const c_void; 14] = [wrong_slot_panic as *const c_void; 14];
        range_vtbl[2] = fake_release as *const c_void;
        range_vtbl[smh_windows_uia_patterns::VTBL_TEXT_RANGE_GET_TEXT] = fake_get_text as *const c_void;

        let mut tp_vtbl: [*const c_void; 10] = [wrong_slot_panic as *const c_void; 10];
        tp_vtbl[smh_windows_uia_patterns::VTBL_TEXT_PATTERN_DOCUMENT_RANGE] = fake_get_doc_range as *const c_void;

        // 1. Normal text
        let mut range = FakeRange { vtbl: range_vtbl.as_ptr(), hr: 0, text: Some("hello world".into()), released: false };
        let mut tp = FakeTextPattern { vtbl: tp_vtbl.as_ptr(), hr: 0, range_ptr: (&mut range as *mut FakeRange) as *mut c_void };
        let (txt, trunc, lower) = unsafe { read_text_pattern_document_bounded((&mut tp as *mut FakeTextPattern) as *mut c_void, 64) }.unwrap();
        assert_eq!(txt, "hello world");
        assert!(!trunc);
        assert_eq!(lower, 11);
        assert!(range.released);

        // 2. Over-cap text triggers truncation
        let mut range2 = FakeRange { vtbl: range_vtbl.as_ptr(), hr: 0, text: Some("0123456789ABCDEF".into()), released: false };
        let mut tp2 = FakeTextPattern { vtbl: tp_vtbl.as_ptr(), hr: 0, range_ptr: (&mut range2 as *mut FakeRange) as *mut c_void };
        let (_t2, trunc2, _l2) = unsafe { read_text_pattern_document_bounded((&mut tp2 as *mut FakeTextPattern) as *mut c_void, 8) }.unwrap();
        assert!(trunc2);
        assert!(range2.released);

        // 3. Null BSTR returns empty non-truncated
        let mut range3 = FakeRange { vtbl: range_vtbl.as_ptr(), hr: 0, text: None, released: false };
        let mut tp3 = FakeTextPattern { vtbl: tp_vtbl.as_ptr(), hr: 0, range_ptr: (&mut range3 as *mut FakeRange) as *mut c_void };
        let (t3, trunc3, _) = unsafe { read_text_pattern_document_bounded((&mut tp3 as *mut FakeTextPattern) as *mut c_void, 64) }.unwrap();
        assert_eq!(t3, "");
        assert!(!trunc3);

        // 4. Failing HRESULT propagates cleanly
        let mut tp4 = FakeTextPattern { vtbl: tp_vtbl.as_ptr(), hr: -2147467259, range_ptr: ptr::null_mut() };
        let err = unsafe { read_text_pattern_document_bounded((&mut tp4 as *mut FakeTextPattern) as *mut c_void, 64) }.unwrap_err();
        assert!(err.contains("get_DocumentRange failed"));
    }
}

