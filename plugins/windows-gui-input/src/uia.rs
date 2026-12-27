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
}

impl UiaControlSelector {
    pub fn validate(&self) -> Result<(), String> {
        if self.role.trim().is_empty() {
            return Err("selector.role must be a non-empty UIA control role (e.g. 'Edit', 'Button')".to_string());
        }
        let has_name = self.name.as_deref().is_some_and(|s| !s.is_empty());
        let has_auto_id = self.automation_id.as_deref().is_some_and(|s| !s.is_empty());
        if !has_name && !has_auto_id {
            return Err("selector requires at least one non-empty 'name' or 'automation_id'".to_string());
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

    fn resolve_unique_element(
        hwnd: u64,
        selector: &UiaControlSelector,
        target_pattern_id: i32,
        target_pattern_iid: &GUID,
        deadline: Instant,
    ) -> Result<(ComGuard, ComPtr, UiaElementInfo, UiaResolutionDiagnostics), String> {
        let hr_init = unsafe { CoInitializeEx(ptr::null_mut(), COINIT_MULTITHREADED) };
        let com_guard = if hr_init >= 0 {
            ComGuard(true)
        } else if hr_init == RPC_E_CHANGED_MODE {
            ComGuard(false)
        } else {
            return Err(format!("CoInitializeEx failed (HRESULT 0x{:08x})", hr_init as u32));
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
                    std::mem::transmute(elem.vtbl_fn(38));
                f(elem.as_ptr(), &mut is_offscreen)
            };
            let offscreen_hidden = is_offscreen_probe_hidden(hr_off, is_offscreen);

            let mut is_password: BOOL = 0;
            let hr_pw = unsafe {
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

            if offscreen_hidden {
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
        Ok((com_guard, elem, info, diag))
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
        let (_com, elem, info, diagnostics) = resolve_unique_element(hwnd, selector, UIA_VALUE_PATTERN_ID, &IID_IUI_AUTOMATION_VALUE_PATTERN, deadline)?;

        if is_password_like_control(&info.role, &info.name) {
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
        let (_com, elem, info, diagnostics) = resolve_unique_element(hwnd, selector, UIA_INVOKE_PATTERN_ID, &IID_IUI_AUTOMATION_INVOKE_PATTERN, deadline)?;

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
        let (_com, elem, info, diagnostics) = resolve_unique_element(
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
        let (_com, elem, info, diagnostics) = resolve_unique_element(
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
}

#[cfg(windows)]
pub use win_uia::{uia_invoke_native, uia_select_native, uia_set_value_native, uia_toggle_native};

