//! Read-only Windows UI Automation (UIA) window text/control inspection.
//! Uses direct Win32 COM FFI (`ole32` / `oleaut32`) with zero additional crate
//! dependencies so workspace builds remain offline and locked.

use crate::win32::{RectPx, WindowInfo};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const DEFAULT_MAX_NODES: usize = 200;
pub const HARD_MAX_NODES: usize = 500;
pub const DEFAULT_MAX_TEXT_CHARS: usize = 300;
pub const HARD_MAX_TEXT_CHARS: usize = 1_000;
pub const DEFAULT_MAX_TOTAL_CHARS: usize = 12_000;
pub const HARD_MAX_TOTAL_CHARS: usize = 24_000;
pub const DEFAULT_TIMEOUT_MS: u64 = 3_000;
pub const MIN_TIMEOUT_MS: u64 = 100;
pub const HARD_TIMEOUT_MS: u64 = 5_000;

pub const MAX_OPTIONAL_STATE_PROBES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UiaRootSelector {
    pub role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub automation_id: Option<String>,
}

pub struct InspectWindowOptions {
    pub expected_pid: Option<u32>,
    pub max_nodes: usize,
    pub max_text_chars: usize,
    pub max_total_chars: usize,
    pub timeout_ms: u64,
    pub include_offscreen: bool,
    pub include_control_states: bool,
    pub include_refs: bool,
    pub interactive_only: bool,
    pub roles: Vec<String>,
    pub name_contains: Option<String>,
    pub automation_id: Option<String>,
    pub root_selector: Option<UiaRootSelector>,
    pub use_cache: bool,
}

impl InspectWindowOptions {
    pub fn has_filters(&self) -> bool {
        self.interactive_only
            || !self.roles.is_empty()
            || self.name_contains.is_some()
            || self.automation_id.is_some()
            || self.root_selector.is_some()
    }

    pub fn role_matches(&self, role: &str) -> bool {
        if self.interactive_only && !is_interactive_role(role) {
            return false;
        }
        if !self.roles.is_empty() && !self.roles.iter().any(|r| r.eq_ignore_ascii_case(role)) {
            return false;
        }
        true
    }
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
            include_control_states: false,
            include_refs: false,
            interactive_only: false,
            roles: Vec::new(),
            name_contains: None,
            automation_id: None,
            root_selector: None,
            use_cache: false,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct UiTextNode {
    #[serde(rename = "ref", skip_serializing_if = "Option::is_none")]
    pub ref_id: Option<String>,
    pub role: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    pub bounds_px: RectPx,
    pub enabled: bool,
    pub focused: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub toggle_state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_selected: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expand_collapse_state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub range_value: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub automation_id: Option<String>,
    #[serde(skip_serializing)]
    pub runtime_id: Option<Vec<i32>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UiaPhaseTimings {
    pub uia_init_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_setup_ms: Option<u64>,
    pub find_all_ms: u64,
    pub traversal_ms: u64,
    pub total_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct InspectWindowStats {
    pub total_descendants: usize,
    pub returned_nodes: usize,
    pub total_text_chars: usize,
    pub redacted_password_nodes: usize,
    pub truncated: bool,
    pub timed_out: bool,
    pub filtered: bool,
    pub complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scoped_root: Option<String>,
    pub elapsed_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phase_timings_ms: Option<UiaPhaseTimings>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_fallback_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_properties_count: Option<usize>,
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
    pub automation_id: Option<String>,
    pub runtime_id: Option<Vec<i32>>,
    pub toggle_state: Option<String>,
    pub is_selected: Option<bool>,
    pub expand_collapse_state: Option<String>,
    pub range_value: Option<f64>,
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
        if let Some(ref r) = n.ref_id {
            let _ = write!(out, "{} ", r);
        }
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
        if let Some(ref ts) = n.toggle_state {
            out.push_str(" toggle=");
            out.push_str(ts);
        }
        if let Some(sel) = n.is_selected {
            out.push_str(if sel { " selected=true" } else { " selected=false" });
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

        if !opts.role_matches(&raw.role) {
            continue;
        }
        if let Some(ref expected_aid) = opts.automation_id {
            if raw.automation_id.as_deref() != Some(expected_aid.as_str()) {
                continue;
            }
        }
        let name_trimmed = raw.name.trim();
        if let Some(ref needle) = opts.name_contains {
            if !name_trimmed
                .to_ascii_lowercase()
                .contains(&needle.to_ascii_lowercase())
            {
                continue;
            }
        }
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

        let ref_id = if opts.include_refs
            && nodes.len() < smh_windows_uia_patterns::snapshots::MAX_REFS_PER_SNAPSHOT
        {
            Some(format!("e{}", nodes.len() + 1))
        } else {
            None
        };
        nodes.push(UiTextNode {
            ref_id,
            role: raw.role,
            name,
            value,
            bounds_px: raw.bounds_px,
            enabled: raw.enabled,
            focused: raw.focused,
            toggle_state: if opts.include_control_states { raw.toggle_state } else { None },
            is_selected: if opts.include_control_states { raw.is_selected } else { None },
            expand_collapse_state: if opts.include_control_states { raw.expand_collapse_state } else { None },
            range_value: if opts.include_control_states { raw.range_value } else { None },
            automation_id: if opts.include_refs { raw.automation_id } else { None },
            runtime_id: if opts.include_refs { raw.runtime_id } else { None },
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
        filtered: opts.has_filters(),
        complete: !truncated && !timed_out,
        scoped_root: None,
        elapsed_ms,
        phase_timings_ms: None,
        cache_mode: None,
        cache_fallback_reason: None,
        cache_properties_count: None,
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
                std::mem::transmute(root.vtbl_fn(smh_windows_uia_patterns::VTBL_ELEM_FIND_ALL));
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
                std::mem::transmute(arr.vtbl_fn(smh_windows_uia_patterns::VTBL_ELEM_ARRAY_LENGTH));
            f(arr.as_ptr(), &mut len)
        };
        if hr_len < 0 {
            return Err(format!("UIAutomation ElementArray::get_Length failed (HRESULT 0x{:08x})", hr_len as u32));
        }
        Ok((arr, len.max(0)))
    };

    let find_all_cached = |root: &ComPtr, cond: &ComPtr, cache_req: &ComPtr| -> Result<(ComPtr, i32), String> {
        let mut arr_raw: *mut c_void = ptr::null_mut();
        let hr = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, i32, *mut c_void, *mut c_void, *mut *mut c_void) -> HRESULT =
                std::mem::transmute(root.vtbl_fn(smh_windows_uia_patterns::VTBL_ELEM_FIND_ALL_BUILD_CACHE));
            f(root.as_ptr(), TREE_SCOPE_DESCENDANTS, cond.as_ptr(), cache_req.as_ptr(), &mut arr_raw)
        };
        if hr < 0 {
            return Err(format!("FindAllBuildCache failed (HRESULT 0x{:08x})", hr as u32));
        }
        let arr = ComPtr::new(arr_raw)
            .ok_or_else(|| "FindAllBuildCache returned null array".to_string())?;
        let mut len: i32 = 0;
        let hr_len = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT =
                std::mem::transmute(arr.vtbl_fn(smh_windows_uia_patterns::VTBL_ELEM_ARRAY_LENGTH));
            f(arr.as_ptr(), &mut len)
        };
        if hr_len < 0 {
            return Err(format!("ElementArray::get_Length failed after FindAllBuildCache (HRESULT 0x{:08x})", hr_len as u32));
        }
        Ok((arr, len.max(0)))
    };

    let build_cache_request = |props: &[i32], patterns: &[i32]| -> Result<ComPtr, String> {
        let mut req_raw: *mut c_void = ptr::null_mut();
        let hr_cr = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT =
                std::mem::transmute(uia.vtbl_fn(smh_windows_uia_patterns::VTBL_UIA_CREATE_CACHE_REQUEST));
            f(uia.as_ptr(), &mut req_raw)
        };
        if hr_cr < 0 {
            return Err(format!("CreateCacheRequest failed (HRESULT 0x{:08x})", hr_cr as u32));
        }
        let req = ComPtr::new(req_raw)
            .ok_or_else(|| "CreateCacheRequest returned null".to_string())?;
        let hr_mode = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, i32) -> HRESULT =
                std::mem::transmute(req.vtbl_fn(smh_windows_uia_patterns::VTBL_CACHE_REQ_PUT_AUTOMATION_ELEMENT_MODE));
            f(req.as_ptr(), smh_windows_uia_patterns::AUTOMATION_ELEMENT_MODE_FULL)
        };
        if hr_mode < 0 {
            return Err(format!("put_AutomationElementMode(Full) failed (HRESULT 0x{:08x})", hr_mode as u32));
        }
        let add_prop: unsafe extern "system" fn(*mut c_void, i32) -> HRESULT = unsafe {
            std::mem::transmute(req.vtbl_fn(smh_windows_uia_patterns::VTBL_CACHE_REQ_ADD_PROPERTY))
        };
        for &pid in props {
            let hr = unsafe { add_prop(req.as_ptr(), pid) };
            if hr < 0 {
                return Err(format!("CacheRequest::AddProperty({pid}) failed (HRESULT 0x{:08x})", hr as u32));
            }
        }
        let add_pat: unsafe extern "system" fn(*mut c_void, i32) -> HRESULT = unsafe {
            std::mem::transmute(req.vtbl_fn(smh_windows_uia_patterns::VTBL_CACHE_REQ_ADD_PATTERN))
        };
        for &pat_id in patterns {
            let hr = unsafe { add_pat(req.as_ptr(), pat_id) };
            if hr < 0 {
                return Err(format!("CacheRequest::AddPattern({pat_id}) failed (HRESULT 0x{:08x})", hr as u32));
            }
        }
        Ok(req)
    };

    let uia_init_ms = start.elapsed().as_millis() as u64;
    let mut cache_setup_ms: Option<u64> = None;
    let mut cache_fallback_reason: Option<String> = None;
    let mut cache_properties_count: Option<usize> = None;
    let mut main_cache_req: Option<ComPtr> = None;

    if opts.use_cache {
        let t_cache = Instant::now();
        // Explicit minimal property set for this query; NEVER includes UIA_ValueValuePropertyId (30045)
        // so raw password values are never prefetched into the cache.
        let mut props = vec![
            smh_windows_uia_patterns::UIA_CONTROL_TYPE_PROPERTY_ID,
            smh_windows_uia_patterns::UIA_IS_OFFSCREEN_PROPERTY_ID,
            smh_windows_uia_patterns::UIA_BOUNDING_RECTANGLE_PROPERTY_ID,
            smh_windows_uia_patterns::UIA_IS_PASSWORD_PROPERTY_ID,
            smh_windows_uia_patterns::UIA_NAME_PROPERTY_ID,
            smh_windows_uia_patterns::UIA_IS_ENABLED_PROPERTY_ID,
            smh_windows_uia_patterns::UIA_HAS_KEYBOARD_FOCUS_PROPERTY_ID,
        ];
        if opts.automation_id.is_some() || opts.include_refs {
            props.push(smh_windows_uia_patterns::UIA_AUTOMATION_ID_PROPERTY_ID);
        }
        if opts.include_refs {
            props.push(smh_windows_uia_patterns::UIA_RUNTIME_ID_PROPERTY_ID);
        }
        let mut patterns = Vec::new();
        if opts.include_control_states {
            patterns.push(smh_windows_uia_patterns::UIA_TOGGLE_PATTERN_ID);
            props.push(smh_windows_uia_patterns::UIA_TOGGLE_TOGGLE_STATE_PROPERTY_ID);
            patterns.push(smh_windows_uia_patterns::UIA_SELECTION_ITEM_PATTERN_ID);
            props.push(smh_windows_uia_patterns::UIA_SELECTION_ITEM_IS_SELECTED_PROPERTY_ID);
        }
        cache_properties_count = Some(props.len());
        match build_cache_request(&props, &patterns) {
            Ok(req) => { main_cache_req = Some(req); }
            Err(err) => { cache_fallback_reason = Some(err); }
        }
        cache_setup_ms = Some(t_cache.elapsed().as_millis() as u64);
    }

    let t_find = Instant::now();
    let mut scoped_root_label: Option<String> = None;
    let mut active_cached = false;
    let (mut arr, mut count) = if let Some(ref root_sel) = opts.root_selector {
        let (all_arr, all_count) = find_all(&root, &true_cond)?;
        let mut matched_root: Option<(ComPtr, String)> = None;
        let mut match_count: usize = 0;
        for idx in 0..all_count {
            if idx % 16 == 0 && Instant::now() >= deadline {
                return Err(format!(
                    "root_selector resolution timed out after {} ms",
                    opts.timeout_ms
                ));
            }
            let mut el_raw: *mut c_void = ptr::null_mut();
            let hr_g = unsafe {
                let f: unsafe extern "system" fn(*mut c_void, i32, *mut *mut c_void) -> HRESULT =
                    std::mem::transmute(all_arr.vtbl_fn(4));
                f(all_arr.as_ptr(), idx, &mut el_raw)
            };
            if hr_g < 0 { continue; }
            let Some(el) = ComPtr::new(el_raw) else { continue; };
            let mut ct: i32 = 0;
            unsafe {
                let f: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT =
                    std::mem::transmute(el.vtbl_fn(21));
                let _ = f(el.as_ptr(), &mut ct);
            }
            let r_str = control_type_name(ct);
            if !r_str.eq_ignore_ascii_case(root_sel.role.trim()) {
                continue;
            }
            let mut pw: BOOL = 0;
            let hr_pw: HRESULT = unsafe {
                let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT =
                    std::mem::transmute(el.vtbl_fn(35));
                f(el.as_ptr(), &mut pw)
            };
            if is_password_probe_redacted(hr_pw, pw) {
                continue;
            }
            let mut off: BOOL = 1;
            let hr_off: HRESULT = unsafe {
                let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT =
                    std::mem::transmute(el.vtbl_fn(38));
                f(el.as_ptr(), &mut off)
            };
            if !opts.include_offscreen && is_offscreen_probe_hidden(hr_off, off) {
                continue;
            }
            let mut nm_bstr: BSTR = ptr::null_mut();
            unsafe {
                let f: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT =
                    std::mem::transmute(el.vtbl_fn(23));
                let _ = f(el.as_ptr(), &mut nm_bstr);
            }
            let nm = bstr_to_string_and_free(nm_bstr);
            if is_password_like_control(r_str, &nm, false) {
                continue;
            }
            if let Some(ref want_name) = root_sel.name {
                if nm != *want_name {
                    continue;
                }
            }
            if let Some(ref want_aid) = root_sel.automation_id {
                let mut aid_bstr: BSTR = ptr::null_mut();
                unsafe {
                    let f: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT =
                        std::mem::transmute(el.vtbl_fn(29));
                    let _ = f(el.as_ptr(), &mut aid_bstr);
                }
                let aid = bstr_to_string_and_free(aid_bstr);
                if aid != *want_aid {
                    continue;
                }
            }
            match_count += 1;
            if match_count == 1 {
                let lbl = if nm.is_empty() {
                    r_str.to_string()
                } else {
                    format!("{r_str} \"{}\"", truncate_chars(&nm, 48).0)
                };
                matched_root = Some((el, lbl));
            }
        }
        if match_count == 0 {
            return Err(format!(
                "root_selector matched no visible non-password control (role='{}')",
                root_sel.role
            ));
        }
        if match_count > 1 {
            return Err(format!(
                "root_selector is ambiguous: matched {match_count} controls (role='{}'); specify name or automation_id",
                root_sel.role
            ));
        }
        let (scoped_el, lbl) = matched_root.unwrap();
        scoped_root_label = Some(lbl);
        if let Some(ref req) = main_cache_req {
            match find_all_cached(&scoped_el, &true_cond, req) {
                Ok(pair) => { active_cached = true; pair }
                Err(err) => { cache_fallback_reason = Some(err); find_all(&scoped_el, &true_cond)? }
            }
        } else { find_all(&scoped_el, &true_cond)? }
    } else if let Some(ref req) = main_cache_req {
        match find_all_cached(&root, &true_cond, req) {
            Ok(pair) => { active_cached = true; pair }
            Err(err) => { cache_fallback_reason = Some(err); find_all(&root, &true_cond)? }
        }
    } else { find_all(&root, &true_cond)? };
    if scoped_root_label.is_none() && count <= 20 && Instant::now() + Duration::from_millis(80) < deadline {
        std::thread::sleep(Duration::from_millis(50));
        let retry_res = if active_cached {
            main_cache_req.as_ref().map_or_else(|| find_all(&root, &true_cond), |req| find_all_cached(&root, &true_cond, req))
        } else { find_all(&root, &true_cond) };
        if let Ok((retry_arr, retry_count)) = retry_res {
            if retry_count > count { arr = retry_arr; count = retry_count; }
        }
    }
    let find_all_ms = t_find.elapsed().as_millis() as u64;
    let t_traversal = Instant::now();

    let mut raw_nodes = Vec::with_capacity((count as usize).min(opts.max_nodes * 2));
    let mut state_probes: usize = 0;
    let mut timed_out = false;

    use smh_windows_uia_patterns as uia_pat;
    let vtbl_ct = if active_cached { uia_pat::VTBL_ELEM_CACHED_CONTROL_TYPE } else { uia_pat::VTBL_ELEM_CURRENT_CONTROL_TYPE };
    let vtbl_off = if active_cached { uia_pat::VTBL_ELEM_CACHED_IS_OFFSCREEN } else { uia_pat::VTBL_ELEM_CURRENT_IS_OFFSCREEN };
    let vtbl_rect = if active_cached { uia_pat::VTBL_ELEM_CACHED_BOUNDING_RECTANGLE } else { uia_pat::VTBL_ELEM_CURRENT_BOUNDING_RECTANGLE };
    let vtbl_pw = if active_cached { uia_pat::VTBL_ELEM_CACHED_IS_PASSWORD } else { uia_pat::VTBL_ELEM_CURRENT_IS_PASSWORD };
    let vtbl_name = if active_cached { uia_pat::VTBL_ELEM_CACHED_NAME } else { uia_pat::VTBL_ELEM_CURRENT_NAME };
    let vtbl_enabled = if active_cached { uia_pat::VTBL_ELEM_CACHED_IS_ENABLED } else { uia_pat::VTBL_ELEM_CURRENT_IS_ENABLED };
    let vtbl_focus = if active_cached { uia_pat::VTBL_ELEM_CACHED_HAS_KEYBOARD_FOCUS } else { uia_pat::VTBL_ELEM_CURRENT_HAS_KEYBOARD_FOCUS };
    let vtbl_aid = if active_cached { uia_pat::VTBL_ELEM_CACHED_AUTOMATION_ID } else { uia_pat::VTBL_ELEM_CURRENT_AUTOMATION_ID };

    for i in 0..count {
        if i % 16 == 0 && Instant::now() >= deadline { timed_out = true; break; }
        let mut elem_raw: *mut c_void = ptr::null_mut();
        let hr_get = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, i32, *mut *mut c_void) -> HRESULT =
                std::mem::transmute(arr.vtbl_fn(uia_pat::VTBL_ELEM_ARRAY_GET_ELEMENT));
            f(arr.as_ptr(), i, &mut elem_raw)
        };
        if hr_get < 0 { continue; }
        let Some(elem) = ComPtr::new(elem_raw) else { continue; };

        let mut ctrl_type: i32 = 0;
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT = std::mem::transmute(elem.vtbl_fn(vtbl_ct));
            let _ = f(elem.as_ptr(), &mut ctrl_type);
        }
        let role_str = control_type_name(ctrl_type);
        if (opts.interactive_only || !opts.roles.is_empty()) && !opts.role_matches(role_str) { continue; }

        let mut is_offscreen: BOOL = 1;
        let hr_off: HRESULT = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT = std::mem::transmute(elem.vtbl_fn(vtbl_off));
            f(elem.as_ptr(), &mut is_offscreen)
        };
        let offscreen_hidden = is_offscreen_probe_hidden(hr_off, is_offscreen);

        let mut rect = RECT::default();
        let hr_rect = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut RECT) -> HRESULT = std::mem::transmute(elem.vtbl_fn(vtbl_rect));
            f(elem.as_ptr(), &mut rect)
        };
        let (width, height) = if hr_rect >= 0 {
            (rect.right.saturating_sub(rect.left).max(0) as u32, rect.bottom.saturating_sub(rect.top).max(0) as u32)
        } else { (0, 0) };
        if !opts.include_offscreen && (offscreen_hidden || width == 0 || height == 0) { continue; }

        let mut is_password: BOOL = 0;
        let hr_pw: HRESULT = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT = std::mem::transmute(elem.vtbl_fn(vtbl_pw));
            f(elem.as_ptr(), &mut is_password)
        };
        let role = role_str.to_string();
        if is_password_probe_redacted(hr_pw, is_password) {
            raw_nodes.push(RawUiNode {
                role, name: String::new(), value: None,
                bounds_px: RectPx { x: rect.left, y: rect.top, width, height },
                enabled: false, focused: false, is_offscreen: offscreen_hidden, is_password: true,
                automation_id: None, runtime_id: None, toggle_state: None, is_selected: None, expand_collapse_state: None, range_value: None,
            });
            continue;
        }

        let mut name_bstr: BSTR = ptr::null_mut();
        let name = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT = std::mem::transmute(elem.vtbl_fn(vtbl_name));
            if f(elem.as_ptr(), &mut name_bstr) >= 0 { bstr_to_string_and_free(name_bstr) } else { String::new() }
        };
        if is_password_like_control(&role, &name, false) {
            raw_nodes.push(RawUiNode {
                role, name: String::new(), value: None,
                bounds_px: RectPx { x: rect.left, y: rect.top, width, height },
                enabled: false, focused: false, is_offscreen: offscreen_hidden, is_password: true,
                automation_id: None, runtime_id: None, toggle_state: None, is_selected: None, expand_collapse_state: None, range_value: None,
            });
            continue;
        }

        let value = if should_query_value(&role) {
            let mut pat_raw: *mut c_void = ptr::null_mut();
            let hr_pat = unsafe {
                let f: unsafe extern "system" fn(*mut c_void, i32, *const GUID, *mut *mut c_void) -> HRESULT =
                    std::mem::transmute(elem.vtbl_fn(uia_pat::VTBL_ELEM_GET_CURRENT_PATTERN_AS));
                f(elem.as_ptr(), UIA_VALUE_PATTERN_ID, &IID_IUI_AUTOMATION_VALUE_PATTERN, &mut pat_raw)
            };
            if hr_pat >= 0 {
                if let Some(pat) = ComPtr::new(pat_raw) {
                    let mut val_bstr: BSTR = ptr::null_mut();
                    let hr_val = unsafe {
                        let f: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT =
                            std::mem::transmute(pat.vtbl_fn(uia_pat::VTBL_VALUE_PATTERN_CURRENT_VALUE));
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
            let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT = std::mem::transmute(elem.vtbl_fn(vtbl_enabled));
            let _ = f(elem.as_ptr(), &mut is_enabled);
        }
        let mut has_focus: BOOL = 0;
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT = std::mem::transmute(elem.vtbl_fn(vtbl_focus));
            let _ = f(elem.as_ptr(), &mut has_focus);
        }

        let (toggle_state, is_selected) = if opts.include_control_states
            && state_probes < MAX_OPTIONAL_STATE_PROBES
            && uia_pat::is_stateful_control_role(&role)
        {
            state_probes += 1;
            let ts = unsafe {
                let (_hr, pat_opt) = if active_cached {
                    uia_pat::query_cached_pattern_on_element(elem.as_ptr(), uia_pat::UIA_TOGGLE_PATTERN_ID, &uia_pat::IID_IUI_AUTOMATION_TOGGLE_PATTERN)
                } else {
                    uia_pat::query_pattern_on_element(elem.as_ptr(), uia_pat::UIA_TOGGLE_PATTERN_ID, &uia_pat::IID_IUI_AUTOMATION_TOGGLE_PATTERN)
                };
                if let Some(pat) = pat_opt {
                    let res = if active_cached { uia_pat::read_cached_toggle_state(pat) } else { uia_pat::read_toggle_state(pat) }
                        .ok().map(|s| s.as_str().to_string());
                    uia_pat::release_com_ptr(pat);
                    res
                } else { None }
            };
            let sel = unsafe {
                let (_hr, pat_opt) = if active_cached {
                    uia_pat::query_cached_pattern_on_element(elem.as_ptr(), uia_pat::UIA_SELECTION_ITEM_PATTERN_ID, &uia_pat::IID_IUI_AUTOMATION_SELECTION_ITEM_PATTERN)
                } else {
                    uia_pat::query_pattern_on_element(elem.as_ptr(), uia_pat::UIA_SELECTION_ITEM_PATTERN_ID, &uia_pat::IID_IUI_AUTOMATION_SELECTION_ITEM_PATTERN)
                };
                if let Some(pat) = pat_opt {
                    let res = if active_cached { uia_pat::read_cached_is_selected(pat) } else { uia_pat::read_is_selected(pat) }.ok();
                    uia_pat::release_com_ptr(pat);
                    res
                } else { None }
            };
            (ts, sel)
        } else { (None, None) };

        let expand_collapse_state = if opts.include_control_states
            && state_probes < MAX_OPTIONAL_STATE_PROBES
            && uia_pat::is_expand_collapse_role(&role)
        {
            state_probes += 1;
            unsafe {
                let (_hr, pat_opt) = uia_pat::query_pattern_on_element(
                    elem.as_ptr(),
                    uia_pat::UIA_EXPAND_COLLAPSE_PATTERN_ID,
                    &uia_pat::IID_IUI_AUTOMATION_EXPAND_COLLAPSE_PATTERN,
                );
                if let Some(pat) = pat_opt {
                    let res = uia_pat::read_expand_collapse_state(pat).ok().map(|s| s.as_str().to_string());
                    uia_pat::release_com_ptr(pat);
                    res
                } else { None }
            }
        } else { None };
        let range_value = if opts.include_control_states
            && state_probes < MAX_OPTIONAL_STATE_PROBES
            && uia_pat::is_range_value_role(&role)
        {
            state_probes += 1;
            unsafe {
                let (_hr, pat_opt) = uia_pat::query_pattern_on_element(
                    elem.as_ptr(),
                    uia_pat::UIA_RANGE_VALUE_PATTERN_ID,
                    &uia_pat::IID_IUI_AUTOMATION_RANGE_VALUE_PATTERN,
                );
                if let Some(pat) = pat_opt {
                    let res = uia_pat::read_range_value_state(pat).ok().map(|s| s.value);
                    uia_pat::release_com_ptr(pat);
                    res
                } else { None }
            }
        } else { None };
        raw_nodes.push(RawUiNode {
            role, name, value,
            bounds_px: RectPx { x: rect.left, y: rect.top, width, height },
            enabled: is_enabled != 0, focused: has_focus != 0,
            is_offscreen: offscreen_hidden, is_password: false,
            automation_id: if opts.automation_id.is_some() || opts.include_refs {
                let mut aid_bstr: BSTR = ptr::null_mut();
                unsafe {
                    let f: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT = std::mem::transmute(elem.vtbl_fn(vtbl_aid));
                    let _ = f(elem.as_ptr(), &mut aid_bstr);
                }
                let s = bstr_to_string_and_free(aid_bstr);
                if s.is_empty() { None } else { Some(s) }
            } else { None },
            runtime_id: if opts.include_refs {
                unsafe {
                    if active_cached {
                        uia_pat::snapshots::read_uia_cached_runtime_id(elem.as_ptr())
                            .or_else(|| uia_pat::snapshots::read_uia_runtime_id(elem.as_ptr()))
                    } else {
                        uia_pat::snapshots::read_uia_runtime_id(elem.as_ptr())
                    }
                }
            } else { None },
            toggle_state, is_selected, expand_collapse_state, range_value,
        });
    }

    let traversal_ms = t_traversal.elapsed().as_millis() as u64;
    let elapsed_ms = start.elapsed().as_millis() as u64;
    let (nodes, mut stats) = filter_and_bound_nodes(raw_nodes, opts, count as usize, timed_out, elapsed_ms);
    stats.scoped_root = scoped_root_label;
    stats.phase_timings_ms = Some(UiaPhaseTimings { uia_init_ms, cache_setup_ms, find_all_ms, traversal_ms, total_ms: elapsed_ms });
    if opts.use_cache {
        stats.cache_mode = Some(if active_cached { "request_local".to_string() } else { "fallback_uncached".to_string() });
        stats.cache_fallback_reason = cache_fallback_reason;
        stats.cache_properties_count = cache_properties_count;
    }
    Ok(WindowTextInspection { window, stats, nodes })
}


/// Maximum UTF-8 byte length accepted for exact control value verification (32 KiB).
pub const MAX_VERIFY_VALUE_UTF8_BYTES: usize = 32 * 1024;
/// Bounded UTF-16 code-unit ceiling passed to `IUIAutomationTextRange::GetText(maxLength)`.
/// Reading `MAX_VERIFY_VALUE_UTF8_BYTES + 1` code units bounds cross-process allocation
/// while guaranteeing truncation detection for any string exceeding 32 KiB UTF-8.
pub const MAX_TEXT_RANGE_GET_TEXT_UNITS: i32 = (MAX_VERIFY_VALUE_UTF8_BYTES as i32) + 1;

pub const UIA_TRAVERSAL_VIEW: &str = "FindAll(TreeScope_Descendants, TrueCondition)";
pub const UIA_DPI_AWARENESS: &str = "per_monitor_v2";
pub const MAX_DIAGNOSTIC_CANDIDATES: usize = 3;

/// Computes lowercase hex SHA-256 using RustCrypto `sha2` (MIT OR Apache-2.0).
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Validates and normalizes a caller-supplied 64-character hex SHA-256 digest.
pub fn normalize_expected_sha256(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("expected_sha256 must be a 64-character hexadecimal SHA-256 digest".to_string());
    }
    Ok(trimmed.to_ascii_lowercase())
}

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
            return Err("selector.role must be a non-empty UIA control role (e.g. 'Edit')".to_string());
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

#[derive(Debug, Clone)]
pub struct VerifyControlValueRequest {
    pub expected_pid: u32,
    pub selector: UiaControlSelector,
    pub expected_value: Option<String>,
    pub expected_sha256: String,
    pub expected_utf8_bytes: Option<usize>,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct VerifiedControlElement {
    pub role: String,
    pub name: String,
    pub automation_id: String,
    pub bounds_px: RectPx,
    pub enabled: bool,
    pub focused: bool,
}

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
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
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
            self.traversal_view, self.dpi_awareness, self.total_descendants,
            self.role_matches, self.offscreen_or_hr_skipped, self.password_or_hr_skipped,
            self.name_matches, self.automation_id_matches, self.bounds_matches, self.final_matches,
        );
        if !self.sample_candidates.is_empty() {
            s.push_str(" candidates=[");
            for (i, c) in self.sample_candidates.iter().enumerate() {
                if i > 0 { s.push_str("; "); }
                s.push_str(&format!(
                    "{} name={:?} id={:?} bounds=({},{},{}x{}) off_hr={} off={} pw_hr={} pw={}",
                    c.role, c.name, c.automation_id,
                    c.bounds_px.x, c.bounds_px.y, c.bounds_px.width, c.bounds_px.height,
                    c.offscreen_hr, c.is_offscreen, c.password_hr, c.is_password
                ));
            }
            s.push(']');
        }
        s
    }
}

#[cfg(windows)]
fn truncate_diag_label(input: &str, max_chars: usize) -> String {
    let mut out: String = input.chars().take(max_chars).collect();
    if input.chars().count() > max_chars {
        out.push_str("...");
    }
    out
}

#[derive(Debug, Clone, Serialize, Default, PartialEq, Eq)]
pub struct ControlValuePatternStatus {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_pattern_hr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_get_hr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text_pattern_hr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document_range_hr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text_range_get_hr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlValueComparison {
    pub exact_match: bool,
    pub normalized_lf_match: Option<bool>,
    pub truncated: bool,
    pub actual_utf8_bytes: Option<usize>,
    pub actual_utf8_bytes_lower_bound: Option<usize>,
    pub actual_sha256: Option<String>,
}

/// Strict, bounded UTF-16 decode result for `verify_control_value`.
/// Never uses lossy replacement (`U+FFFD`) and caps allocation before decoding when
/// `units.len() > max_utf8_bytes` (since every UTF-16 code unit encodes to >= 1 UTF-8 byte).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoundedUtf16Decode {
    Valid(String),
    Truncated { utf16_units: usize },
    InvalidUtf16 { utf16_units: usize },
}

pub fn decode_utf16_bounded(units: &[u16], max_utf8_bytes: usize) -> BoundedUtf16Decode {
    if units.len() > max_utf8_bytes {
        return BoundedUtf16Decode::Truncated { utf16_units: units.len() };
    }
    match String::from_utf16(units) {
        Ok(text) => {
            if text.len() > max_utf8_bytes {
                BoundedUtf16Decode::Truncated { utf16_units: units.len() }
            } else {
                BoundedUtf16Decode::Valid(text)
            }
        }
        Err(_) => BoundedUtf16Decode::InvalidUtf16 { utf16_units: units.len() },
    }
}

/// Pure comparison helper for `verify_control_value`.
/// Guarantees that a truncated value (`source_truncated || actual.len() > MAX_VERIFY_VALUE_UTF8_BYTES`)
/// NEVER reports `exact_match = true` or `normalized_lf_match = Some(true)`.
pub fn evaluate_control_value_match(
    actual: &str,
    source_truncated: bool,
    expected_value: Option<&str>,
    expected_sha256: &str,
) -> ControlValueComparison {
    let len = actual.len();
    let truncated = source_truncated || len > MAX_VERIFY_VALUE_UTF8_BYTES;
    if truncated {
        return ControlValueComparison {
            exact_match: false,
            normalized_lf_match: expected_value.map(|_| false),
            truncated: true,
            // When source_truncated is true, full UTF-8 byte length is unknown; report lower bound only.
            actual_utf8_bytes: if source_truncated { None } else { Some(len) },
            actual_utf8_bytes_lower_bound: Some(len),
            actual_sha256: None,
        };
    }
    let actual_sha = sha256_hex(actual.as_bytes());
    let exact_match = match expected_value {
        Some(exp) => actual.as_bytes() == exp.as_bytes() && actual_sha == expected_sha256,
        None => actual_sha == expected_sha256,
    };
    let normalized_lf_match = expected_value.map(|exp| {
        actual.replace("\r\n", "\n") == exp.replace("\r\n", "\n")
    });
    ControlValueComparison {
        exact_match,
        normalized_lf_match,
        truncated: false,
        actual_utf8_bytes: Some(len),
        actual_utf8_bytes_lower_bound: None,
        actual_sha256: Some(actual_sha),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ControlValueVerification {
    pub window: WindowInfo,
    pub element: VerifiedControlElement,
    pub value_source: String,
    pub exact_match: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub normalized_lf_match: Option<bool>,
    pub truncated: bool,
    pub max_utf8_bytes: usize,
    pub actual_utf8_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual_utf8_bytes_lower_bound: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual_utf16_units: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_utf8_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual_sha256: Option<String>,
    pub expected_sha256: String,
    pub pattern_status: ControlValuePatternStatus,
    pub diagnostics: UiaResolutionDiagnostics,
    pub elapsed_ms: u64,
}



#[derive(Debug, Clone)]
pub struct InspectControlStateRequest {
    pub expected_pid: u32,
    pub selector: UiaControlSelector,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct TogglePatternState {
    pub supported: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pattern_hr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_hr: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct SelectionItemPatternState {
    pub supported: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_selected: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pattern_hr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_hr: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct ExpandCollapsePatternState {
    pub supported: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pattern_hr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_hr: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct ScrollPatternState {
    pub supported: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub horizontally_scrollable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vertically_scrollable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub horizontal_scroll_percent: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vertical_scroll_percent: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub horizontal_view_size: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vertical_view_size: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pattern_hr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_hr: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct ScrollItemPatternState {
    pub supported: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pattern_hr: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct RangeValuePatternState {
    pub supported: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minimum: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maximum: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub small_change: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub large_change: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_read_only: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pattern_hr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_hr: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct ItemContainerPatternState {
    pub supported: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pattern_hr: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct VirtualizedItemPatternState {
    pub supported: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pattern_hr: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct ControlPatternStates {
    pub toggle: TogglePatternState,
    pub selection_item: SelectionItemPatternState,
    pub expand_collapse: ExpandCollapsePatternState,
    pub scroll: ScrollPatternState,
    pub scroll_item: ScrollItemPatternState,
    pub range_value: RangeValuePatternState,
    pub item_container: ItemContainerPatternState,
    pub virtualized_item: VirtualizedItemPatternState,
}

#[derive(Debug, Clone, Serialize)]
pub struct ControlStateInspection {
    pub window: WindowInfo,
    pub element: VerifiedControlElement,
    pub patterns: ControlPatternStates,
    pub diagnostics: UiaResolutionDiagnostics,
    pub elapsed_ms: u64,
}

#[cfg(not(windows))]
pub fn inspect_control_state_uia(
    _window: WindowInfo,
    _req: &InspectControlStateRequest,
) -> Result<ControlStateInspection, String> {
    Err("unsupported platform: windows_gui_read requires Windows".to_string())
}

#[cfg(not(windows))]
pub fn verify_control_value_uia(
    _window: WindowInfo,
    _req: &VerifyControlValueRequest,
) -> Result<ControlValueVerification, String> {
    Err("unsupported platform: windows_gui_read requires Windows".to_string())
}

#[cfg(windows)]
#[allow(clippy::upper_case_acronyms)]
pub fn verify_control_value_uia(
    window: WindowInfo,
    req: &VerifyControlValueRequest,
) -> Result<ControlValueVerification, String> {
    match run_single_control_uia(window, &req.selector, req.timeout_ms, "verify_control_value", SingleControlMode::VerifyValue(req))? {
        SingleControlOutput::VerifyValue(v) => Ok(v),
        SingleControlOutput::InspectState(_) | SingleControlOutput::VirtualizedLookup(_) => unreachable!(),
    }
}

#[cfg(windows)]
#[allow(clippy::upper_case_acronyms)]
pub fn inspect_control_state_uia(
    window: WindowInfo,
    req: &InspectControlStateRequest,
) -> Result<ControlStateInspection, String> {
    match run_single_control_uia(window, &req.selector, req.timeout_ms, "inspect_control_state", SingleControlMode::InspectState)? {
        SingleControlOutput::InspectState(s) => Ok(s),
        SingleControlOutput::VerifyValue(_) | SingleControlOutput::VirtualizedLookup(_) => unreachable!(),
    }
}

/// Outcome of an opt-in, strictly read-only `ItemContainerPattern::FindItemByProperty` lookup.
/// NEVER calls `VirtualizedItemPattern::Realize()` or scrolls.
#[derive(Debug, Clone, Serialize)]
pub struct VirtualizedPlaceholderInfo {
    pub role: String,
    pub name: String,
    pub automation_id: String,
    pub is_offscreen: Option<bool>,
    pub bounds_px: Option<RectPx>,
    pub supports_virtualized_item_pattern: bool,
    pub virtualized_pattern_hr: Option<String>,
    pub item_container_hr: String,
}

#[derive(Debug, Clone)]
pub enum VirtualizedLookupOutcome {
    Placeholder(VirtualizedPlaceholderInfo),
    Ambiguous { match_count_lower_bound: usize },
    NotFound,
    Unsupported { reason: String },
    RedactedPassword,
}

#[derive(Debug, Clone)]
pub struct VirtualizedLookupResult {
    pub outcome: VirtualizedLookupOutcome,
    pub elapsed_ms: u64,
}

#[cfg(not(windows))]
pub fn find_virtualized_item_uia(
    _window: &WindowInfo,
    _container: &UiaControlSelector,
    _property_id: i32,
    _value: &str,
    _timeout_ms: u64,
) -> Result<VirtualizedLookupResult, String> {
    Ok(VirtualizedLookupResult {
        outcome: VirtualizedLookupOutcome::Unsupported {
            reason: "windows_uia_unavailable_on_this_platform".to_string(),
        },
        elapsed_ms: 0,
    })
}

#[cfg(windows)]
pub fn find_virtualized_item_uia(
    window: &WindowInfo,
    container: &UiaControlSelector,
    property_id: i32,
    value: &str,
    timeout_ms: u64,
) -> Result<VirtualizedLookupResult, String> {
    match run_single_control_uia(
        window.clone(),
        container,
        timeout_ms.clamp(MIN_TIMEOUT_MS, HARD_TIMEOUT_MS),
        "find_element(virtualized_lookup)",
        SingleControlMode::VirtualizedLookup { property_id, value },
    ) {
        Ok(SingleControlOutput::VirtualizedLookup(res)) => Ok(res),
        Ok(_) => Err("internal mismatch in find_virtualized_item_uia".to_string()),
        Err(e) if e.contains("matched 0") => Ok(VirtualizedLookupResult {
            outcome: VirtualizedLookupOutcome::Unsupported {
                reason: "container_not_found".to_string(),
            },
            elapsed_ms: 0,
        }),
        Err(e) => Err(e),
    }
}

#[cfg(windows)]
enum SingleControlMode<'a> {
    VerifyValue(&'a VerifyControlValueRequest),
    InspectState,
    VirtualizedLookup { property_id: i32, value: &'a str },
}

#[cfg(windows)]
#[allow(clippy::large_enum_variant)]
enum SingleControlOutput {
    VerifyValue(ControlValueVerification),
    InspectState(ControlStateInspection),
    VirtualizedLookup(VirtualizedLookupResult),
}

#[cfg(windows)]
#[allow(clippy::upper_case_acronyms)]
fn run_single_control_uia(
    window: WindowInfo,
    selector: &UiaControlSelector,
    timeout_ms: u64,
    op_name: &str,
    mode: SingleControlMode<'_>,
) -> Result<SingleControlOutput, String> {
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
    const UIA_TEXT_PATTERN_ID: i32 = 10014;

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
    const IID_IUI_AUTOMATION_VALUE_PATTERN: GUID = GUID {
        data1: 0xa94c_d8b1, data2: 0x0844, data3: 0x4cd6,
        data4: [0x9d, 0x2d, 0x64, 0x05, 0x37, 0xab, 0x39, 0xe9],
    };
    // Windows SDK UIAutomationClient.h: IUIAutomationTextPattern
    const IID_IUI_AUTOMATION_TEXT_PATTERN: GUID = GUID {
        data1: 0x32eb_a289, data2: 0x3583, data3: 0x42c9,
        data4: [0x9c, 0x59, 0x3b, 0x6d, 0x9a, 0x1e, 0x9b, 0x6a],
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
        fn SysFreeString(bstr: BSTR);
        fn SysStringLen(bstr: BSTR) -> u32;
    }

    struct ComGuard(bool);
    impl Drop for ComGuard {
        fn drop(&mut self) { if self.0 { unsafe { CoUninitialize() }; } }
    }

    fn bstr_to_string_len_and_free(bstr: BSTR) -> (String, usize) {
        if bstr.is_null() { return (String::new(), 0); }
        unsafe {
            let len = SysStringLen(bstr) as usize;
            let slice = std::slice::from_raw_parts(bstr, len);
            let out = String::from_utf16_lossy(slice);
            SysFreeString(bstr);
            (out, len)
        }
    }
    fn bstr_to_bounded_utf16_and_free(
        bstr: BSTR,
        max_utf8_bytes: usize,
        text_range_cap: Option<usize>,
    ) -> BoundedUtf16Decode {
        if bstr.is_null() {
            return BoundedUtf16Decode::Valid(String::new());
        }
        unsafe {
            let len = SysStringLen(bstr) as usize;
            if len > max_utf8_bytes || text_range_cap.is_some_and(|cap| len >= cap) {
                SysFreeString(bstr);
                return BoundedUtf16Decode::Truncated { utf16_units: len };
            }
            let slice = std::slice::from_raw_parts(bstr, len);
            let decoded = decode_utf16_bounded(slice, max_utf8_bytes);
            SysFreeString(bstr);
            decoded
        }
    }
    fn fmt_hr(hr: HRESULT) -> String { format!("0x{:08x}", hr as u32) }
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

    let start = Instant::now();
    let deadline = start + Duration::from_millis(timeout_ms);

    let hr_init = unsafe { CoInitializeEx(ptr::null_mut(), COINIT_MULTITHREADED) };
    let _com_guard = if hr_init >= 0 {
        ComGuard(true)
    } else if hr_init == RPC_E_CHANGED_MODE {
        ComGuard(false)
    } else {
        return Err(format!("CoInitializeEx failed with HRESULT {}", fmt_hr(hr_init)));
    };

    let mut uia_raw: *mut c_void = ptr::null_mut();
    let hr_create = unsafe {
        CoCreateInstance(
            &CLSID_CUI_AUTOMATION, ptr::null_mut(), CLSCTX_INPROC_SERVER,
            &IID_IUI_AUTOMATION, &mut uia_raw,
        )
    };
    if hr_create < 0 {
        return Err(format!("CoCreateInstance(CUIAutomation) failed (HRESULT {})", fmt_hr(hr_create)));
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
        return Err(format!("UIAutomation ElementFromHandle failed for hwnd {} (HRESULT {})", window.hwnd, fmt_hr(hr_el)));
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
        return Err(format!("UIAutomation CreateTrueCondition failed (HRESULT {})", fmt_hr(hr_cond)));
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
            return Err(format!("UIAutomation FindAll failed (HRESULT {})", fmt_hr(hr)));
        }
        let arr = ComPtr::new(arr_raw).ok_or_else(|| "UIAutomation FindAll returned null array".to_string())?;
        let mut len: i32 = 0;
        let hr_len = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT =
                std::mem::transmute(arr.vtbl_fn(3));
            f(arr.as_ptr(), &mut len)
        };
        if hr_len < 0 {
            return Err(format!("UIAutomation ElementArray::get_Length failed (HRESULT {})", fmt_hr(hr_len)));
        }
        Ok((arr, len.max(0)))
    };

    let (mut arr, mut count) = find_all(&root, &true_cond)?;
    if count <= 20 && Instant::now() + Duration::from_millis(80) < deadline {
        std::thread::sleep(Duration::from_millis(50));
        if let Ok((retry_arr, retry_count)) = find_all(&root, &true_cond) {
            if retry_count > count { arr = retry_arr; count = retry_count; }
        }
    }
    let mut diag = UiaResolutionDiagnostics {
        traversal_view: UIA_TRAVERSAL_VIEW.to_string(),
        dpi_awareness: UIA_DPI_AWARENESS.to_string(),
        total_descendants: count as usize,
        role_matches: 0, offscreen_or_hr_skipped: 0, password_or_hr_skipped: 0,
        name_matches: 0, automation_id_matches: 0, bounds_matches: 0, final_matches: 0,
        sample_candidates: Vec::new(),
    };

    struct MatchedElem { elem: ComPtr, info: VerifiedControlElement }
    let mut matches: Vec<MatchedElem> = Vec::new();

    for i in 0..count {
        if i % 16 == 0 && Instant::now() >= deadline {
            return Err(format!(
                "{op_name} timed out after {} ms ({})",
                timeout_ms, diag.compact_summary()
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
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT =
                std::mem::transmute(elem.vtbl_fn(21));
            let _ = f(elem.as_ptr(), &mut ctrl_type);
        }
        let role = control_type_name(ctrl_type).to_string();
        if !role.eq_ignore_ascii_case(selector.role.trim()) { continue; }
        diag.role_matches += 1;

        let mut is_offscreen: BOOL = 1;
        let hr_off: HRESULT = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT =
                std::mem::transmute(elem.vtbl_fn(38));
            f(elem.as_ptr(), &mut is_offscreen)
        };
        let offscreen_hidden = is_offscreen_probe_hidden(hr_off, is_offscreen);

        let mut is_password: BOOL = 0;
        let hr_pw: HRESULT = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT =
                std::mem::transmute(elem.vtbl_fn(35));
            f(elem.as_ptr(), &mut is_password)
        };
        let pw_redacted = is_password_probe_redacted(hr_pw, is_password);

        let mut rect = RECT::default();
        let hr_rect = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut RECT) -> HRESULT =
                std::mem::transmute(elem.vtbl_fn(43));
            f(elem.as_ptr(), &mut rect)
        };
        let (width, height) = if hr_rect >= 0 {
            (rect.right.saturating_sub(rect.left).max(0) as u32, rect.bottom.saturating_sub(rect.top).max(0) as u32)
        } else { (0, 0) };
        let bounds_px = RectPx { x: rect.left, y: rect.top, width, height };

        if pw_redacted {
            diag.password_or_hr_skipped += 1;
            if diag.sample_candidates.len() < MAX_DIAGNOSTIC_CANDIDATES {
                diag.sample_candidates.push(UiaCandidateSummary {
                    role, name: String::new(), automation_id: String::new(), bounds_px,
                    offscreen_hr: fmt_hr(hr_off), is_offscreen: offscreen_hidden,
                    password_hr: fmt_hr(hr_pw), is_password: true,
                });
            }
            continue;
        }

        let mut name_bstr: BSTR = ptr::null_mut();
        let name = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT =
                std::mem::transmute(elem.vtbl_fn(23));
            if f(elem.as_ptr(), &mut name_bstr) >= 0 { bstr_to_string_len_and_free(name_bstr).0 } else { String::new() }
        };

        if is_password_like_control(&role, &name, false) {
            diag.password_or_hr_skipped += 1;
            if diag.sample_candidates.len() < MAX_DIAGNOSTIC_CANDIDATES {
                diag.sample_candidates.push(UiaCandidateSummary {
                    role, name: String::new(), automation_id: String::new(), bounds_px,
                    offscreen_hr: fmt_hr(hr_off), is_offscreen: offscreen_hidden,
                    password_hr: fmt_hr(hr_pw), is_password: true,
                });
            }
            continue;
        }

        let mut auto_bstr: BSTR = ptr::null_mut();
        let automation_id = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT =
                std::mem::transmute(elem.vtbl_fn(29));
            if f(elem.as_ptr(), &mut auto_bstr) >= 0 { bstr_to_string_len_and_free(auto_bstr).0 } else { String::new() }
        };

        if diag.sample_candidates.len() < MAX_DIAGNOSTIC_CANDIDATES {
            diag.sample_candidates.push(UiaCandidateSummary {
                role: role.clone(),
                name: truncate_diag_label(&name, 60),
                automation_id: truncate_diag_label(&automation_id, 48),
                bounds_px: bounds_px.clone(),
                offscreen_hr: fmt_hr(hr_off), is_offscreen: offscreen_hidden,
                password_hr: fmt_hr(hr_pw), is_password: false,
            });
        }

        if offscreen_hidden || width == 0 || height == 0 {
            diag.offscreen_or_hr_skipped += 1;
            continue;
        }

        let name_ok = match selector.name.as_deref() {
            Some(expected) if !expected.is_empty() => name == expected,
            _ => true,
        };
        if name_ok && selector.name.as_deref().is_some_and(|s| !s.is_empty()) { diag.name_matches += 1; }

        let id_ok = match selector.automation_id.as_deref() {
            Some(expected) if !expected.is_empty() => automation_id == expected,
            _ => true,
        };
        if id_ok && selector.automation_id.as_deref().is_some_and(|s| !s.is_empty()) { diag.automation_id_matches += 1; }

        let bounds_ok = match selector.expected_bounds_px.as_ref() {
            Some(exp) => bounds_px == *exp,
            None => true,
        };
        if bounds_ok && selector.expected_bounds_px.is_some() { diag.bounds_matches += 1; }

        let runtime_id_ok = match selector.expected_runtime_id.as_deref() {
            Some(exp) if !exp.is_empty() => {
                unsafe { smh_windows_uia_patterns::snapshots::read_uia_runtime_id(elem.as_ptr()) }
                    .as_deref()
                    == Some(exp)
            }
            _ => true,
        };

        if name_ok && id_ok && bounds_ok && runtime_id_ok {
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
            matches.push(MatchedElem {
                elem,
                info: VerifiedControlElement {
                    role, name, automation_id, bounds_px,
                    enabled: is_enabled != 0, focused: has_focus != 0,
                },
            });
        }
    }

    diag.final_matches = matches.len();
    if matches.is_empty() {
        return Err(format!(
            "{op_name} found no matching visible non-password control in hwnd {} ({})",
            window.hwnd, diag.compact_summary()
        ));
    }
    if matches.len() > 1 {
        return Err(format!(
            "{op_name} matched {} controls in hwnd {}; refine selector ({})",
            matches.len(), window.hwnd, diag.compact_summary()
        ));
    }

    let matched = matches.pop().unwrap();
    let req = match mode {
        SingleControlMode::InspectState => {
            let mut patterns = ControlPatternStates::default();
            unsafe {
                let (hr_tp, pat_opt) = smh_windows_uia_patterns::query_pattern_on_element(
                    matched.elem.as_ptr(),
                    smh_windows_uia_patterns::UIA_TOGGLE_PATTERN_ID,
                    &smh_windows_uia_patterns::IID_IUI_AUTOMATION_TOGGLE_PATTERN,
                );
                patterns.toggle.pattern_hr = Some(fmt_hr(hr_tp));
                if let Some(pat) = pat_opt {
                    patterns.toggle.supported = true;
                    match smh_windows_uia_patterns::read_toggle_state(pat) {
                        Ok(st) => {
                            patterns.toggle.state = Some(st.as_str().to_string());
                            patterns.toggle.state_hr = Some(fmt_hr(0));
                        }
                        Err(hr_st) => {
                            patterns.toggle.state_hr = Some(fmt_hr(hr_st));
                        }
                    }
                    smh_windows_uia_patterns::release_com_ptr(pat);
                }
                let (hr_sp, pat_opt) = smh_windows_uia_patterns::query_pattern_on_element(
                    matched.elem.as_ptr(),
                    smh_windows_uia_patterns::UIA_SELECTION_ITEM_PATTERN_ID,
                    &smh_windows_uia_patterns::IID_IUI_AUTOMATION_SELECTION_ITEM_PATTERN,
                );
                patterns.selection_item.pattern_hr = Some(fmt_hr(hr_sp));
                if let Some(pat) = pat_opt {
                    patterns.selection_item.supported = true;
                    match smh_windows_uia_patterns::read_is_selected(pat) {
                        Ok(sel) => {
                            patterns.selection_item.is_selected = Some(sel);
                            patterns.selection_item.state_hr = Some(fmt_hr(0));
                        }
                        Err(hr_st) => {
                            patterns.selection_item.state_hr = Some(fmt_hr(hr_st));
                        }
                    }
                    smh_windows_uia_patterns::release_com_ptr(pat);
                }
                let (hr_ec, pat_opt) = smh_windows_uia_patterns::query_pattern_on_element(
                    matched.elem.as_ptr(),
                    smh_windows_uia_patterns::UIA_EXPAND_COLLAPSE_PATTERN_ID,
                    &smh_windows_uia_patterns::IID_IUI_AUTOMATION_EXPAND_COLLAPSE_PATTERN,
                );
                patterns.expand_collapse.pattern_hr = Some(fmt_hr(hr_ec));
                if let Some(pat) = pat_opt {
                    patterns.expand_collapse.supported = true;
                    match smh_windows_uia_patterns::read_expand_collapse_state(pat) {
                        Ok(st) => {
                            patterns.expand_collapse.state = Some(st.as_str().to_string());
                            patterns.expand_collapse.state_hr = Some(fmt_hr(0));
                        }
                        Err(hr_st) => { patterns.expand_collapse.state_hr = Some(fmt_hr(hr_st)); }
                    }
                    smh_windows_uia_patterns::release_com_ptr(pat);
                }
                let (hr_sc, pat_opt) = smh_windows_uia_patterns::query_pattern_on_element(
                    matched.elem.as_ptr(),
                    smh_windows_uia_patterns::UIA_SCROLL_PATTERN_ID,
                    &smh_windows_uia_patterns::IID_IUI_AUTOMATION_SCROLL_PATTERN,
                );
                patterns.scroll.pattern_hr = Some(fmt_hr(hr_sc));
                if let Some(pat) = pat_opt {
                    patterns.scroll.supported = true;
                    match smh_windows_uia_patterns::read_scroll_state(pat) {
                        Ok(st) => {
                            patterns.scroll.horizontally_scrollable = Some(st.horizontally_scrollable);
                            patterns.scroll.vertically_scrollable = Some(st.vertically_scrollable);
                            patterns.scroll.horizontal_scroll_percent = st.horizontal_scroll_percent;
                            patterns.scroll.vertical_scroll_percent = st.vertical_scroll_percent;
                            patterns.scroll.horizontal_view_size = st.horizontal_view_size;
                            patterns.scroll.vertical_view_size = st.vertical_view_size;
                            patterns.scroll.state_hr = Some(fmt_hr(0));
                        }
                        Err(hr_st) => { patterns.scroll.state_hr = Some(fmt_hr(hr_st)); }
                    }
                    smh_windows_uia_patterns::release_com_ptr(pat);
                }
                let (hr_si, pat_opt) = smh_windows_uia_patterns::query_pattern_on_element(
                    matched.elem.as_ptr(),
                    smh_windows_uia_patterns::UIA_SCROLL_ITEM_PATTERN_ID,
                    &smh_windows_uia_patterns::IID_IUI_AUTOMATION_SCROLL_ITEM_PATTERN,
                );
                patterns.scroll_item.pattern_hr = Some(fmt_hr(hr_si));
                if let Some(pat) = pat_opt {
                    patterns.scroll_item.supported = true;
                    smh_windows_uia_patterns::release_com_ptr(pat);
                }
                let (hr_rv, pat_opt) = smh_windows_uia_patterns::query_pattern_on_element(
                    matched.elem.as_ptr(),
                    smh_windows_uia_patterns::UIA_RANGE_VALUE_PATTERN_ID,
                    &smh_windows_uia_patterns::IID_IUI_AUTOMATION_RANGE_VALUE_PATTERN,
                );
                patterns.range_value.pattern_hr = Some(fmt_hr(hr_rv));
                if let Some(pat) = pat_opt {
                    patterns.range_value.supported = true;
                    match smh_windows_uia_patterns::read_range_value_state(pat) {
                        Ok(st) => {
                            patterns.range_value.value = Some(st.value);
                            patterns.range_value.minimum = Some(st.minimum);
                            patterns.range_value.maximum = Some(st.maximum);
                            patterns.range_value.small_change = Some(st.small_change);
                            patterns.range_value.large_change = Some(st.large_change);
                            patterns.range_value.is_read_only = Some(st.is_read_only);
                            patterns.range_value.state_hr = Some(fmt_hr(0));
                        }
                        Err(hr_st) => { patterns.range_value.state_hr = Some(fmt_hr(hr_st)); }
                    }
                    smh_windows_uia_patterns::release_com_ptr(pat);
                }
                let (hr_ic, pat_opt) = smh_windows_uia_patterns::query_pattern_on_element(
                    matched.elem.as_ptr(),
                    smh_windows_uia_patterns::UIA_ITEM_CONTAINER_PATTERN_ID,
                    &smh_windows_uia_patterns::IID_IUI_AUTOMATION_ITEM_CONTAINER_PATTERN,
                );
                patterns.item_container.pattern_hr = Some(fmt_hr(hr_ic));
                if let Some(pat) = pat_opt {
                    patterns.item_container.supported = true;
                    smh_windows_uia_patterns::release_com_ptr(pat);
                }
                let (hr_vi, pat_opt) = smh_windows_uia_patterns::query_pattern_on_element(
                    matched.elem.as_ptr(),
                    smh_windows_uia_patterns::UIA_VIRTUALIZED_ITEM_PATTERN_ID,
                    &smh_windows_uia_patterns::IID_IUI_AUTOMATION_VIRTUALIZED_ITEM_PATTERN,
                );
                patterns.virtualized_item.pattern_hr = Some(fmt_hr(hr_vi));
                if let Some(pat) = pat_opt {
                    patterns.virtualized_item.supported = true;
                    smh_windows_uia_patterns::release_com_ptr(pat);
                }
            }
            return Ok(SingleControlOutput::InspectState(ControlStateInspection {
                window,
                element: matched.info,
                patterns,
                diagnostics: diag,
                elapsed_ms: start.elapsed().as_millis() as u64,
            }));
        }
        SingleControlMode::VirtualizedLookup { property_id, value } => {
            let (hr_ic, ic_pat_opt) = unsafe {
                smh_windows_uia_patterns::query_pattern_on_element(
                    matched.elem.as_ptr(),
                    smh_windows_uia_patterns::UIA_ITEM_CONTAINER_PATTERN_ID,
                    &smh_windows_uia_patterns::IID_IUI_AUTOMATION_ITEM_CONTAINER_PATTERN,
                )
            };
            let ic_pat = match ic_pat_opt.and_then(ComPtr::new) {
                Some(p) => p,
                None => {
                    return Ok(SingleControlOutput::VirtualizedLookup(VirtualizedLookupResult {
                        outcome: VirtualizedLookupOutcome::Unsupported {
                            reason: format!(
                                "container_does_not_support_item_container_pattern (hr={})",
                                fmt_hr(hr_ic)
                            ),
                        },
                        elapsed_ms: start.elapsed().as_millis() as u64,
                    }));
                }
            };
            let first_raw = match unsafe {
                smh_windows_uia_patterns::find_item_by_string_property(
                    ic_pat.as_ptr(),
                    ptr::null_mut(),
                    property_id,
                    value,
                )
            } {
                Ok(Some(p)) => p,
                Ok(None) => {
                    return Ok(SingleControlOutput::VirtualizedLookup(VirtualizedLookupResult {
                        outcome: VirtualizedLookupOutcome::NotFound,
                        elapsed_ms: start.elapsed().as_millis() as u64,
                    }));
                }
                Err(hr) => {
                    return Ok(SingleControlOutput::VirtualizedLookup(VirtualizedLookupResult {
                        outcome: VirtualizedLookupOutcome::Unsupported {
                            reason: format!("find_item_by_property_failed (hr={})", fmt_hr(hr)),
                        },
                        elapsed_ms: start.elapsed().as_millis() as u64,
                    }));
                }
            };
            let first = match ComPtr::new(first_raw) {
                Some(e) => e,
                None => {
                    return Ok(SingleControlOutput::VirtualizedLookup(VirtualizedLookupResult {
                        outcome: VirtualizedLookupOutcome::NotFound,
                        elapsed_ms: start.elapsed().as_millis() as u64,
                    }));
                }
            };
            if let Ok(Some(second_raw)) = unsafe {
                smh_windows_uia_patterns::find_item_by_string_property(
                    ic_pat.as_ptr(),
                    first.as_ptr(),
                    property_id,
                    value,
                )
            } {
                unsafe { smh_windows_uia_patterns::release_com_ptr(second_raw) };
                return Ok(SingleControlOutput::VirtualizedLookup(VirtualizedLookupResult {
                    outcome: VirtualizedLookupOutcome::Ambiguous {
                        match_count_lower_bound: 2,
                    },
                    elapsed_ms: start.elapsed().as_millis() as u64,
                }));
            }
            let (hr_vi, vi_pat_opt) = unsafe {
                smh_windows_uia_patterns::query_pattern_on_element(
                    first.as_ptr(),
                    smh_windows_uia_patterns::UIA_VIRTUALIZED_ITEM_PATTERN_ID,
                    &smh_windows_uia_patterns::IID_IUI_AUTOMATION_VIRTUALIZED_ITEM_PATTERN,
                )
            };
            let supports_virtualized_item_pattern = if let Some(pat) = vi_pat_opt {
                unsafe { smh_windows_uia_patterns::release_com_ptr(pat) };
                true
            } else {
                false
            };
            let mut is_pw: BOOL = 1;
            let hr_pw = unsafe {
                let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT =
                    std::mem::transmute(first.vtbl_fn(35));
                f(first.as_ptr(), &mut is_pw)
            };
            if smh_windows_uia_patterns::is_virtualized_placeholder_pw_redacted(
                hr_pw,
                is_pw,
                supports_virtualized_item_pattern,
            ) {
                return Ok(SingleControlOutput::VirtualizedLookup(VirtualizedLookupResult {
                    outcome: VirtualizedLookupOutcome::RedactedPassword,
                    elapsed_ms: start.elapsed().as_millis() as u64,
                }));
            }
            let mut ct: i32 = 0;
            let hr_ct = unsafe {
                let f: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT =
                    std::mem::transmute(first.vtbl_fn(21));
                f(first.as_ptr(), &mut ct)
            };
            let role = if hr_ct >= 0 {
                control_type_name(ct).to_string()
            } else {
                "Custom".to_string()
            };
            let mut name_bstr: BSTR = ptr::null_mut();
            let hr_name = unsafe {
                let f: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT =
                    std::mem::transmute(first.vtbl_fn(23));
                f(first.as_ptr(), &mut name_bstr)
            };
            let name = if hr_name >= 0 && !name_bstr.is_null() {
                bstr_to_string_len_and_free(name_bstr).0
            } else {
                String::new()
            };
            let mut aid_bstr: BSTR = ptr::null_mut();
            let hr_aid = unsafe {
                let f: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT =
                    std::mem::transmute(first.vtbl_fn(29));
                f(first.as_ptr(), &mut aid_bstr)
            };
            let automation_id = if hr_aid >= 0 && !aid_bstr.is_null() {
                bstr_to_string_len_and_free(aid_bstr).0
            } else {
                String::new()
            };
            if is_password_like_control(&role, &name, false) {
                return Ok(SingleControlOutput::VirtualizedLookup(VirtualizedLookupResult {
                    outcome: VirtualizedLookupOutcome::RedactedPassword,
                    elapsed_ms: start.elapsed().as_millis() as u64,
                }));
            }
            let mut off: BOOL = 1;
            let hr_off = unsafe {
                let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT =
                    std::mem::transmute(first.vtbl_fn(38));
                f(first.as_ptr(), &mut off)
            };
            let is_offscreen = if hr_off >= 0 { Some(off != 0) } else { None };
            let mut rect = RECT::default();
            let hr_rect = unsafe {
                let f: unsafe extern "system" fn(*mut c_void, *mut RECT) -> HRESULT =
                    std::mem::transmute(first.vtbl_fn(43));
                f(first.as_ptr(), &mut rect)
            };
            let bounds_px = if hr_rect >= 0 && rect.right > rect.left && rect.bottom > rect.top {
                Some(RectPx {
                    x: rect.left,
                    y: rect.top,
                    width: (rect.right - rect.left) as u32,
                    height: (rect.bottom - rect.top) as u32,
                })
            } else {
                None
            };
            return Ok(SingleControlOutput::VirtualizedLookup(VirtualizedLookupResult {
                outcome: VirtualizedLookupOutcome::Placeholder(VirtualizedPlaceholderInfo {
                    role,
                    name,
                    automation_id,
                    is_offscreen,
                    bounds_px,
                    supports_virtualized_item_pattern,
                    virtualized_pattern_hr: Some(fmt_hr(hr_vi)),
                    item_container_hr: fmt_hr(hr_ic),
                }),
                elapsed_ms: start.elapsed().as_millis() as u64,
            }));
        }
        SingleControlMode::VerifyValue(r) => r,
    };
    let mut pattern_status = ControlValuePatternStatus::default();

    // 1. Primary read: IUIAutomationValuePattern::get_CurrentValue (vtbl[4]).
    let mut val_pat_raw: *mut c_void = ptr::null_mut();
    let hr_vpat = unsafe {
        let f: unsafe extern "system" fn(*mut c_void, i32, *const GUID, *mut *mut c_void) -> HRESULT =
            std::mem::transmute(matched.elem.vtbl_fn(14));
        f(matched.elem.as_ptr(), UIA_VALUE_PATTERN_ID, &IID_IUI_AUTOMATION_VALUE_PATTERN, &mut val_pat_raw)
    };
    pattern_status.value_pattern_hr = Some(fmt_hr(hr_vpat));

    let value_pat_result: Option<BoundedUtf16Decode> = if hr_vpat >= 0 {
        if let Some(pat) = ComPtr::new(val_pat_raw) {
            let mut val_bstr: BSTR = ptr::null_mut();
            let hr_vget = unsafe {
                let f: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT =
                    std::mem::transmute(pat.vtbl_fn(4));
                f(pat.as_ptr(), &mut val_bstr)
            };
            pattern_status.value_get_hr = Some(fmt_hr(hr_vget));
            if hr_vget >= 0 {
                Some(bstr_to_bounded_utf16_and_free(val_bstr, MAX_VERIFY_VALUE_UTF8_BYTES, None))
            } else { None }
        } else { None }
    } else { None };

    // 2. Fallback read: IUIAutomationTextPattern::get_DocumentRange (vtbl[7]) ->
    //    IUIAutomationTextRange::GetText(MAX_TEXT_RANGE_GET_TEXT_UNITS) (vtbl[12]).
    let mut text_pat_result: Option<BoundedUtf16Decode> = None;
    let need_text_fallback = match value_pat_result.as_ref() {
        None => true,
        Some(BoundedUtf16Decode::Valid(s)) => s.is_empty(),
        Some(BoundedUtf16Decode::Truncated { .. } | BoundedUtf16Decode::InvalidUtf16 { .. }) => false,
    };
    if need_text_fallback {
        let mut txt_pat_raw: *mut c_void = ptr::null_mut();
        let hr_tpat = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, i32, *const GUID, *mut *mut c_void) -> HRESULT =
                std::mem::transmute(matched.elem.vtbl_fn(14));
            f(matched.elem.as_ptr(), UIA_TEXT_PATTERN_ID, &IID_IUI_AUTOMATION_TEXT_PATTERN, &mut txt_pat_raw)
        };
        pattern_status.text_pattern_hr = Some(fmt_hr(hr_tpat));
        if hr_tpat >= 0 {
            if let Some(tpat) = ComPtr::new(txt_pat_raw) {
                let mut range_raw: *mut c_void = ptr::null_mut();
                let hr_doc = unsafe {
                    let f: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT =
                        std::mem::transmute(tpat.vtbl_fn(7));
                    f(tpat.as_ptr(), &mut range_raw)
                };
                pattern_status.document_range_hr = Some(fmt_hr(hr_doc));
                if hr_doc >= 0 {
                    if let Some(range) = ComPtr::new(range_raw) {
                        let mut text_bstr: BSTR = ptr::null_mut();
                        let hr_gt = unsafe {
                            let f: unsafe extern "system" fn(*mut c_void, i32, *mut BSTR) -> HRESULT =
                                std::mem::transmute(range.vtbl_fn(12));
                            f(range.as_ptr(), MAX_TEXT_RANGE_GET_TEXT_UNITS, &mut text_bstr)
                        };
                        pattern_status.text_range_get_hr = Some(fmt_hr(hr_gt));
                        if hr_gt >= 0 {
                            text_pat_result = Some(bstr_to_bounded_utf16_and_free(
                                text_bstr,
                                MAX_VERIFY_VALUE_UTF8_BYTES,
                                Some(MAX_TEXT_RANGE_GET_TEXT_UNITS as usize),
                            ));
                        }
                    }
                }
            }
        }
    }

    let elapsed_ms = start.elapsed().as_millis() as u64;
    let selected: Option<(&'static str, BoundedUtf16Decode)> = match (value_pat_result, text_pat_result) {
        (Some(BoundedUtf16Decode::Valid(v)), Some(t)) if v.is_empty() && !matches!(&t, BoundedUtf16Decode::Valid(ts) if ts.is_empty()) => {
            Some(("text_pattern", t))
        }
        (Some(v), _) => Some(("value_pattern", v)),
        (None, Some(t)) => Some(("text_pattern", t)),
        (None, None) => None,
    };

    match selected {
        Some((source, BoundedUtf16Decode::Valid(actual))) => {
            let cmp = evaluate_control_value_match(
                &actual, false, req.expected_value.as_deref(), &req.expected_sha256,
            );
            Ok(SingleControlOutput::VerifyValue(ControlValueVerification {
                window, element: matched.info, value_source: source.to_string(),
                exact_match: cmp.exact_match, normalized_lf_match: cmp.normalized_lf_match,
                truncated: cmp.truncated, max_utf8_bytes: MAX_VERIFY_VALUE_UTF8_BYTES,
                actual_utf8_bytes: cmp.actual_utf8_bytes,
                actual_utf8_bytes_lower_bound: cmp.actual_utf8_bytes_lower_bound,
                actual_utf16_units: None,
                expected_utf8_bytes: req.expected_utf8_bytes,
                actual_sha256: cmp.actual_sha256, expected_sha256: req.expected_sha256.clone(),
                pattern_status, diagnostics: diag, elapsed_ms,
            }))
        }
        Some((source, BoundedUtf16Decode::Truncated { utf16_units })) => {
            pattern_status.error = Some(format!(
                "control value exceeded {} byte UTF-8 cap before allocation ({} UTF-16 units)",
                MAX_VERIFY_VALUE_UTF8_BYTES, utf16_units
            ));
            Ok(SingleControlOutput::VerifyValue(ControlValueVerification {
                window, element: matched.info, value_source: source.to_string(),
                exact_match: false, normalized_lf_match: req.expected_value.as_ref().map(|_| false),
                truncated: true, max_utf8_bytes: MAX_VERIFY_VALUE_UTF8_BYTES,
                actual_utf8_bytes: None,
                actual_utf8_bytes_lower_bound: Some(utf16_units),
                actual_utf16_units: Some(utf16_units),
                expected_utf8_bytes: req.expected_utf8_bytes,
                actual_sha256: None, expected_sha256: req.expected_sha256.clone(),
                pattern_status, diagnostics: diag, elapsed_ms,
            }))
        }
        Some((source, BoundedUtf16Decode::InvalidUtf16 { utf16_units })) => {
            pattern_status.error = Some(format!(
                "control value contains invalid UTF-16 (unpaired surrogate; {} UTF-16 units); failing closed without lossy replacement",
                utf16_units
            ));
            Ok(SingleControlOutput::VerifyValue(ControlValueVerification {
                window, element: matched.info, value_source: source.to_string(),
                exact_match: false, normalized_lf_match: req.expected_value.as_ref().map(|_| false),
                truncated: false, max_utf8_bytes: MAX_VERIFY_VALUE_UTF8_BYTES,
                actual_utf8_bytes: None,
                actual_utf8_bytes_lower_bound: None,
                actual_utf16_units: Some(utf16_units),
                expected_utf8_bytes: req.expected_utf8_bytes,
                actual_sha256: None, expected_sha256: req.expected_sha256.clone(),
                pattern_status, diagnostics: diag, elapsed_ms,
            }))
        }
        None => {
            pattern_status.error = Some("control exposes neither readable ValuePattern nor TextPattern".to_string());
            Ok(SingleControlOutput::VerifyValue(ControlValueVerification {
                window, element: matched.info, value_source: "none".to_string(),
                exact_match: false, normalized_lf_match: req.expected_value.as_ref().map(|_| false),
                truncated: false, max_utf8_bytes: MAX_VERIFY_VALUE_UTF8_BYTES,
                actual_utf8_bytes: None,
                actual_utf8_bytes_lower_bound: None,
                actual_utf16_units: None,
                expected_utf8_bytes: req.expected_utf8_bytes,
                actual_sha256: None, expected_sha256: req.expected_sha256.clone(),
                pattern_status, diagnostics: diag, elapsed_ms,
            }))
        }
    }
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
                automation_id: None,
                runtime_id: None,
                is_password: is_password_probe_redacted(-2147467259, 0), toggle_state: None, is_selected: None, expand_collapse_state: None, range_value: None,
            },
            RawUiNode {
                role: "Button".into(),
                name: "Send".into(),
                value: None,
                bounds_px: RectPx { x: 120, y: 10, width: 50, height: 24 },
                enabled: true,
                focused: false,
                is_offscreen: false,
                automation_id: None,
                runtime_id: None,
                is_password: is_password_probe_redacted(0, 0), toggle_state: None, is_selected: None, expand_collapse_state: None, range_value: None,
            },
        ];
        let (nodes, stats) = filter_and_bound_nodes(raw, &InspectWindowOptions::default(), 2, false, 1);
        assert_eq!(stats.redacted_password_nodes, 1);
        assert_eq!(stats.returned_nodes, 1);
        assert_eq!(nodes[0].role, "Button");
        assert_eq!(nodes[0].name, "Send");
    }

    #[test]
    fn decode_utf16_bounded_rejects_unpaired_surrogates_and_caps_before_allocation() {
        // Unpaired high surrogate must fail closed (never produce U+FFFD).
        let bad = [0x0041u16, 0xD800u16, 0x0042u16];
        assert_eq!(
            decode_utf16_bounded(&bad, MAX_VERIFY_VALUE_UTF8_BYTES),
            BoundedUtf16Decode::InvalidUtf16 { utf16_units: 3 }
        );
        // Valid surrogate pair (?? = U+1F680 = 0xD83D 0xDE80) decodes cleanly.
        let rocket = [0xD83Du16, 0xDE80u16];
        assert_eq!(
            decode_utf16_bounded(&rocket, MAX_VERIFY_VALUE_UTF8_BYTES),
            BoundedUtf16Decode::Valid("\u{1F680}".to_string())
        );
        // Pre-allocation cap: > 32 KiB UTF-16 units returns Truncated immediately.
        let too_many_units = vec![0x0041u16; MAX_VERIFY_VALUE_UTF8_BYTES + 1];
        assert_eq!(
            decode_utf16_bounded(&too_many_units, MAX_VERIFY_VALUE_UTF8_BYTES),
            BoundedUtf16Decode::Truncated { utf16_units: MAX_VERIFY_VALUE_UTF8_BYTES + 1 }
        );
        // Multi-byte UTF-8 overflow: 12,000 CJK chars (12,000 UTF-16 units -> 36,000 UTF-8 bytes > 32,768).
        let cjk_overflow = vec![0x65E5u16; 12_000];
        assert_eq!(
            decode_utf16_bounded(&cjk_overflow, MAX_VERIFY_VALUE_UTF8_BYTES),
            BoundedUtf16Decode::Truncated { utf16_units: 12_000 }
        );
    }

    #[test]
    fn source_truncated_reports_unknown_utf8_bytes_and_separate_lower_bound() {
        let cmp = evaluate_control_value_match("prefix", true, Some("prefix"), &sha256_hex(b"prefix"));
        assert!(cmp.truncated);
        assert!(!cmp.exact_match);
        assert_eq!(cmp.actual_utf8_bytes, None);
        assert_eq!(cmp.actual_utf8_bytes_lower_bound, Some(6));
        assert_eq!(cmp.actual_sha256, None);
    }
}
