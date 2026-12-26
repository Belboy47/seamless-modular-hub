//! Read-only Windows UI Automation (UIA) window text/control inspection.
//! Uses direct Win32 COM FFI (`ole32` / `oleaut32`) with zero additional crate
//! dependencies so workspace builds remain offline and locked.

use crate::win32::{RectPx, WindowInfo};
use serde::Serialize;

pub const DEFAULT_MAX_NODES: usize = 200;
pub const HARD_MAX_NODES: usize = 500;
pub const DEFAULT_MAX_TEXT_CHARS: usize = 300;
pub const HARD_MAX_TEXT_CHARS: usize = 1_000;
pub const DEFAULT_MAX_TOTAL_CHARS: usize = 12_000;
pub const HARD_MAX_TOTAL_CHARS: usize = 24_000;
pub const DEFAULT_TIMEOUT_MS: u64 = 3_000;
pub const MIN_TIMEOUT_MS: u64 = 100;
pub const HARD_TIMEOUT_MS: u64 = 5_000;

#[derive(Debug, Clone)]
pub struct InspectWindowOptions {
    pub expected_pid: Option<u32>,
    pub max_nodes: usize,
    pub max_text_chars: usize,
    pub max_total_chars: usize,
    pub timeout_ms: u64,
    pub include_offscreen: bool,
}

impl Default for InspectWindowOptions {
    fn default() -> Self {
        Self {
            expected_pid: None,
            max_nodes: DEFAULT_MAX_NODES,
            max_text_chars: DEFAULT_MAX_TEXT_CHARS,
            max_total_chars: DEFAULT_MAX_TOTAL_CHARS,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            include_offscreen: false,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct UiTextNode {
    pub role: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    pub bounds_px: RectPx,
    pub enabled: bool,
    pub focused: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct InspectWindowStats {
    pub total_descendants: usize,
    pub returned_nodes: usize,
    pub total_text_chars: usize,
    pub redacted_password_nodes: usize,
    pub truncated: bool,
    pub timed_out: bool,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct WindowTextInspection {
    pub window: WindowInfo,
    pub stats: InspectWindowStats,
    pub nodes: Vec<UiTextNode>,
}

/// Raw candidate node collected before redaction, filtering, and budget enforcement.
#[derive(Debug, Clone)]
pub struct RawUiNode {
    pub role: String,
    pub name: String,
    pub value: Option<String>,
    pub bounds_px: RectPx,
    pub enabled: bool,
    pub focused: bool,
    pub is_offscreen: bool,
    pub is_password: bool,
}

pub fn truncate_chars(input: &str, max_chars: usize) -> (String, bool) {
    let normalized = input.replace("\r\n", "\n");
    let count = normalized.chars().count();
    if count <= max_chars {
        (normalized, false)
    } else {
        let truncated: String = normalized.chars().take(max_chars).collect();
        (truncated, true)
    }
}

/// Fail-closed check for UIA `get_CurrentIsPassword`: any failing HRESULT (`hr < 0`)
/// or non-zero `BOOL` treats the control as sensitive so its name/value are never read.
pub fn is_password_probe_redacted(hr: i32, is_password: i32) -> bool {
    hr < 0 || is_password != 0
}

/// Fail-closed check for UIA `get_CurrentIsOffscreen`, aligned with `windows_gui_input`:
/// any failing HRESULT (`hr < 0`) or non-zero `BOOL` treats the control as offscreen.
pub fn is_offscreen_probe_hidden(hr: i32, is_offscreen: i32) -> bool {
    hr < 0 || is_offscreen != 0
}

pub fn is_password_like_control(role: &str, name: &str, is_password: bool) -> bool {
    if is_password {
        return true;
    }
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

fn is_interactive_role(role: &str) -> bool {
    matches!(
        role,
        "Button"
            | "Edit"
            | "Document"
            | "TabItem"
            | "MenuItem"
            | "CheckBox"
            | "RadioButton"
            | "ComboBox"
            | "Hyperlink"
            | "SplitButton"
    )
}

/// Applies visibility filtering, password redaction, and node/char budgets to raw UI nodes.
/// Formats bounded `UiTextNode`s into a compact, model-friendly line-oriented text
/// representation (inspired by MIT-licensed `windows2text` compact output):
/// `ROLE [x,y,w,h] [disabled|focused] "name" val="value"`
/// Preserves exact roles, physical bounds, state flags, document URLs, composer text,
/// and all prior redaction/truncation guarantees with zero app-specific logic.
pub fn format_nodes_compact(nodes: &[UiTextNode]) -> String {
    let mut out = String::new();
    for (idx, n) in nodes.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        use std::fmt::Write as _;
        let _ = write!(
            out,
            "{} [{},{},{},{}]",
            n.role, n.bounds_px.x, n.bounds_px.y, n.bounds_px.width, n.bounds_px.height
        );
        match (n.enabled, n.focused) {
            (false, true) => out.push_str(" disabled,focused"),
            (false, false) => out.push_str(" disabled"),
            (true, true) => out.push_str(" focused"),
            (true, false) => {}
        }
        if !n.name.is_empty() {
            if let Ok(escaped) = serde_json::to_string(&n.name) {
                out.push(' ');
                out.push_str(&escaped);
            }
        }
        if let Some(ref val) = n.value {
            if let Ok(escaped) = serde_json::to_string(val) {
                out.push_str(" val=");
                out.push_str(&escaped);
            }
        }
    }
    out
}

pub fn filter_and_bound_nodes(
    raw_nodes: Vec<RawUiNode>,
    opts: &InspectWindowOptions,
    total_descendants: usize,
    timed_out: bool,
    elapsed_ms: u64,
) -> (Vec<UiTextNode>, InspectWindowStats) {
    let mut nodes = Vec::new();
    let mut total_text_chars = 0usize;
    let mut redacted_password_nodes = 0usize;
    let mut truncated = timed_out;

    for raw in raw_nodes {
        if !opts.include_offscreen
            && (raw.is_offscreen || raw.bounds_px.width == 0 || raw.bounds_px.height == 0)
        {
            continue;
        }

        if is_password_like_control(&raw.role, &raw.name, raw.is_password) {
            redacted_password_nodes += 1;
            continue;
        }

        let name_trimmed = raw.name.trim();
        let value_trimmed = raw.value.as_deref().map(str::trim).filter(|v| !v.is_empty());

        if name_trimmed.is_empty() && value_trimmed.is_none() && !is_interactive_role(&raw.role) {
            continue;
        }

        if nodes.len() >= opts.max_nodes {
            truncated = true;
            break;
        }

        let remaining_total = opts.max_total_chars.saturating_sub(total_text_chars);
        let (name, name_cut) = if name_trimmed.is_empty() {
            (String::new(), false)
        } else {
            let cap = opts.max_text_chars.min(remaining_total);
            if cap == 0 {
                truncated = true;
                break;
            }
            truncate_chars(name_trimmed, cap)
        };
        total_text_chars += name.chars().count();
        if name_cut {
            truncated = true;
        }

        let remaining_after_name = opts.max_total_chars.saturating_sub(total_text_chars);
        let value = match value_trimmed {
            None => None,
            Some(v) => {
                let cap = opts.max_text_chars.min(remaining_after_name);
                if cap == 0 {
                    truncated = true;
                    None
                } else {
                    let (val, val_cut) = truncate_chars(v, cap);
                    total_text_chars += val.chars().count();
                    if val_cut {
                        truncated = true;
                    }
                    Some(val)
                }
            }
        };

        nodes.push(UiTextNode {
            role: raw.role,
            name,
            value,
            bounds_px: raw.bounds_px,
            enabled: raw.enabled,
            focused: raw.focused,
        });

        if total_text_chars >= opts.max_total_chars {
            truncated = true;
            break;
        }
    }

    let stats = InspectWindowStats {
        total_descendants,
        returned_nodes: nodes.len(),
        total_text_chars,
        redacted_password_nodes,
        truncated,
        timed_out,
        elapsed_ms,
    };
    (nodes, stats)
}

#[cfg(not(windows))]
pub fn inspect_window_uia(
    _window: WindowInfo,
    _opts: &InspectWindowOptions,
) -> Result<WindowTextInspection, String> {
    Err("unsupported platform: windows_gui_read requires Windows".to_string())
}
#[cfg(windows)]
#[allow(clippy::upper_case_acronyms)]
pub fn inspect_window_uia(
    window: WindowInfo,
    opts: &InspectWindowOptions,
) -> Result<WindowTextInspection, String> {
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
    const UIA_VALUE_PATTERN_ID: i32 = 10002;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct GUID {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct RECT {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    const CLSID_CUI_AUTOMATION: GUID = GUID {
        data1: 0xff48_dba4,
        data2: 0x60ef,
        data3: 0x4201,
        data4: [0xaa, 0x87, 0x54, 0x10, 0x3e, 0xef, 0x59, 0x4e],
    };

    const IID_IUI_AUTOMATION: GUID = GUID {
        data1: 0x30cb_e57d,
        data2: 0xd9d0,
        data3: 0x452a,
        data4: [0xab, 0x13, 0x7a, 0xc5, 0xac, 0x48, 0x25, 0xee],
    };

    const IID_IUI_AUTOMATION_VALUE_PATTERN: GUID = GUID {
        data1: 0xa94c_d8b1,
        data2: 0x0844,
        data3: 0x4cd6,
        data4: [0x9d, 0x2d, 0x64, 0x05, 0x37, 0xab, 0x39, 0xe9],
    };

    #[repr(C)]
    struct ComUnknown {
        vtbl: *const *const c_void,
    }

    struct ComPtr(*mut ComUnknown);

    impl ComPtr {
        fn new(ptr: *mut c_void) -> Option<Self> {
            if ptr.is_null() { None } else { Some(Self(ptr as *mut ComUnknown)) }
        }
        fn as_ptr(&self) -> *mut c_void {
            self.0 as *mut c_void
        }
        unsafe fn vtbl_fn(&self, index: usize) -> *const c_void {
            let vtbl = (*self.0).vtbl;
            *vtbl.add(index)
        }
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
            rclsid: *const GUID,
            punk_outer: *mut c_void,
            dw_cls_context: u32,
            riid: *const GUID,
            ppv: *mut *mut c_void,
        ) -> HRESULT;
    }

    #[link(name = "oleaut32")]
    extern "system" {
        fn SysFreeString(bstr: BSTR);
        fn SysStringLen(bstr: BSTR) -> u32;
    }

    struct ComGuard(bool);
    impl Drop for ComGuard {
        fn drop(&mut self) {
            if self.0 {
                unsafe { CoUninitialize() };
            }
        }
    }

    fn bstr_to_string_and_free(bstr: BSTR) -> String {
        if bstr.is_null() {
            return String::new();
        }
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

    fn should_query_value(role: &str) -> bool {
        matches!(role, "Edit" | "Document" | "ComboBox" | "Slider" | "Spinner" | "Custom")
    }

    let start = Instant::now();
    let deadline = start + Duration::from_millis(opts.timeout_ms);

    let hr_init = unsafe { CoInitializeEx(ptr::null_mut(), COINIT_MULTITHREADED) };
    let _com_guard = if hr_init >= 0 {
        ComGuard(true)
    } else if hr_init == RPC_E_CHANGED_MODE {
        ComGuard(false)
    } else {
        return Err(format!("CoInitializeEx failed with HRESULT 0x{:08x}", hr_init as u32));
    };

    let mut uia_raw: *mut c_void = ptr::null_mut();
    let hr_create = unsafe {
        CoCreateInstance(
            &CLSID_CUI_AUTOMATION, ptr::null_mut(), CLSCTX_INPROC_SERVER,
            &IID_IUI_AUTOMATION, &mut uia_raw,
        )
    };
    if hr_create < 0 {
        return Err(format!("CoCreateInstance(CUIAutomation) failed (HRESULT 0x{:08x})", hr_create as u32));
    }
    let uia = ComPtr::new(uia_raw)
        .ok_or_else(|| "CoCreateInstance(CUIAutomation) returned null".to_string())?;

    let mut root_raw: *mut c_void = ptr::null_mut();
    let hr_el = unsafe {
        let f: unsafe extern "system" fn(*mut c_void, HWND, *mut *mut c_void) -> HRESULT =
            std::mem::transmute(uia.vtbl_fn(6));
        f(uia.as_ptr(), window.hwnd as usize as HWND, &mut root_raw)
    };
    if hr_el < 0 {
        return Err(format!("UIAutomation ElementFromHandle failed for hwnd {} (HRESULT 0x{:08x})", window.hwnd, hr_el as u32));
    }
    let root = ComPtr::new(root_raw)
        .ok_or_else(|| format!("UIAutomation ElementFromHandle returned null for hwnd {}", window.hwnd))?;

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

    let find_all = |root: &ComPtr, cond: &ComPtr| -> Result<(ComPtr, i32), String> {
        let mut arr_raw: *mut c_void = ptr::null_mut();
        let hr = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, i32, *mut c_void, *mut *mut c_void) -> HRESULT =
                std::mem::transmute(root.vtbl_fn(6));
            f(root.as_ptr(), TREE_SCOPE_DESCENDANTS, cond.as_ptr(), &mut arr_raw)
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

    let mut raw_nodes = Vec::with_capacity((count as usize).min(opts.max_nodes * 2));
    let mut timed_out = false;

    for i in 0..count {
        if i % 16 == 0 && Instant::now() >= deadline {
            timed_out = true;
            break;
        }
        let mut elem_raw: *mut c_void = ptr::null_mut();
        let hr_get = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, i32, *mut *mut c_void) -> HRESULT =
                std::mem::transmute(arr.vtbl_fn(4));
            f(arr.as_ptr(), i, &mut elem_raw)
        };
        if hr_get < 0 { continue; }
        let Some(elem) = ComPtr::new(elem_raw) else { continue; };

        let mut is_offscreen: BOOL = 1;
        let hr_off: HRESULT = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT =
                std::mem::transmute(elem.vtbl_fn(38));
            f(elem.as_ptr(), &mut is_offscreen)
        };
        let offscreen_hidden = is_offscreen_probe_hidden(hr_off, is_offscreen);

        let mut rect = RECT::default();
        let hr_rect = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut RECT) -> HRESULT =
                std::mem::transmute(elem.vtbl_fn(43));
            f(elem.as_ptr(), &mut rect)
        };
        let (width, height) = if hr_rect >= 0 {
            (rect.right.saturating_sub(rect.left).max(0) as u32, rect.bottom.saturating_sub(rect.top).max(0) as u32)
        } else {
            (0, 0)
        };

        if !opts.include_offscreen && (offscreen_hidden || width == 0 || height == 0) {
            continue;
        }

        let mut is_password: BOOL = 0;
        let hr_pw: HRESULT = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT =
                std::mem::transmute(elem.vtbl_fn(35));
            f(elem.as_ptr(), &mut is_password)
        };

        let mut ctrl_type: i32 = 0;
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT =
                std::mem::transmute(elem.vtbl_fn(21));
            let _ = f(elem.as_ptr(), &mut ctrl_type);
        }
        let role = control_type_name(ctrl_type).to_string();

        if is_password_probe_redacted(hr_pw, is_password) {
            raw_nodes.push(RawUiNode {
                role, name: String::new(), value: None,
                bounds_px: RectPx { x: rect.left, y: rect.top, width, height },
                enabled: false, focused: false, is_offscreen: offscreen_hidden, is_password: true,
            });
            continue;
        }

        let mut name_bstr: BSTR = ptr::null_mut();
        let name = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT =
                std::mem::transmute(elem.vtbl_fn(23));
            if f(elem.as_ptr(), &mut name_bstr) >= 0 { bstr_to_string_and_free(name_bstr) } else { String::new() }
        };

        if is_password_like_control(&role, &name, false) {
            raw_nodes.push(RawUiNode {
                role, name: String::new(), value: None,
                bounds_px: RectPx { x: rect.left, y: rect.top, width, height },
                enabled: false, focused: false, is_offscreen: offscreen_hidden, is_password: true,
            });
            continue;
        }

        let value = if should_query_value(&role) {
            let mut pat_raw: *mut c_void = ptr::null_mut();
            let hr_pat = unsafe {
                let f: unsafe extern "system" fn(*mut c_void, i32, *const GUID, *mut *mut c_void) -> HRESULT =
                    std::mem::transmute(elem.vtbl_fn(14));
                f(elem.as_ptr(), UIA_VALUE_PATTERN_ID, &IID_IUI_AUTOMATION_VALUE_PATTERN, &mut pat_raw)
            };
            if hr_pat >= 0 {
                if let Some(pat) = ComPtr::new(pat_raw) {
                    let mut val_bstr: BSTR = ptr::null_mut();
                    let hr_val = unsafe {
                        let f: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT =
                            std::mem::transmute(pat.vtbl_fn(4));
                        f(pat.as_ptr(), &mut val_bstr)
                    };
                    if hr_val >= 0 {
                        let v = bstr_to_string_and_free(val_bstr);
                        if v.trim().is_empty() { None } else { Some(v) }
                    } else { None }
                } else { None }
            } else { None }
        } else { None };

        let mut is_enabled: BOOL = 1;
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT =
                std::mem::transmute(elem.vtbl_fn(28));
            let _ = f(elem.as_ptr(), &mut is_enabled);
        }

        let mut has_focus: BOOL = 0;
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT =
                std::mem::transmute(elem.vtbl_fn(26));
            let _ = f(elem.as_ptr(), &mut has_focus);
        }

        raw_nodes.push(RawUiNode {
            role, name, value,
            bounds_px: RectPx { x: rect.left, y: rect.top, width, height },
            enabled: is_enabled != 0, focused: has_focus != 0,
            is_offscreen: offscreen_hidden, is_password: false,
        });
    }

    let elapsed_ms = start.elapsed().as_millis() as u64;
    let (nodes, stats) = filter_and_bound_nodes(raw_nodes, opts, count as usize, timed_out, elapsed_ms);
    Ok(WindowTextInspection { window, stats, nodes })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_password_hresult_failure_fails_closed_and_omits_name_and_value() {
        // Failing HRESULT must fail closed even when output BOOL stayed 0.
        assert!(is_password_probe_redacted(-2147467259, 0));
        assert!(is_offscreen_probe_hidden(-2147467259, 0));
        assert!(is_offscreen_probe_hidden(0, 1));
        assert!(!is_offscreen_probe_hidden(0, 0)); // E_FAIL
        assert!(is_password_probe_redacted(-2147220991, 0)); // UIA_E_ELEMENTNOTAVAILABLE
        assert!(is_password_probe_redacted(0, 1));
        assert!(!is_password_probe_redacted(0, 0));

        // When a node is flagged via failed IsPassword probe, filter_and_bound_nodes
        // omits it completely (never emitting name or value) and counts it as redacted.
        let raw = vec![
            RawUiNode {
                role: "Edit".into(),
                name: "UnverifiedField".into(),
                value: Some("must-not-leak".into()),
                bounds_px: RectPx { x: 10, y: 10, width: 100, height: 24 },
                enabled: true,
                focused: false,
                is_offscreen: false,
                is_password: is_password_probe_redacted(-2147467259, 0),
            },
            RawUiNode {
                role: "Button".into(),
                name: "Send".into(),
                value: None,
                bounds_px: RectPx { x: 120, y: 10, width: 50, height: 24 },
                enabled: true,
                focused: false,
                is_offscreen: false,
                is_password: is_password_probe_redacted(0, 0),
            },
        ];
        let (nodes, stats) = filter_and_bound_nodes(raw, &InspectWindowOptions::default(), 2, false, 1);
        assert_eq!(stats.redacted_password_nodes, 1);
        assert_eq!(stats.returned_nodes, 1);
        assert_eq!(nodes[0].role, "Button");
        assert_eq!(nodes[0].name, "Send");
    }
}
