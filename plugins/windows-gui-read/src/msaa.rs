//! Opt-in, strictly read-only legacy MSAA (`IAccessible`) fallback for `windows_gui_read`.
//!
//! Uses direct `oleacc.dll` / `oleaut32.dll` / `ole32.dll` / `user32.dll` FFI with zero
//! additional crate dependencies so `--locked --offline` and `--no-default-features`
//! builds remain unaffected.
//!
//! Safety and contract invariants:
//! - Strictly read-only: never invokes `accDoDefaultAction`, `accSelect`, `put_accName`,
//!   `put_accValue`, or `get_accValue`.
//! - Scoped to an explicitly targeted window (`hwnd`, `expected_pid`) and optional validated
//!   child `control_hwnd` (`control_hwnd == hwnd || IsChild(hwnd, control_hwnd)`). No global
//!   window discovery, no desktop root traversal, no recursive tree walk (direct children only).
//! - Fail-closed password protection: checks `get_accState` (`STATE_SYSTEM_PROTECTED`) BEFORE
//!   calling `get_accName`; protected controls terminate the scan as `Incomplete("redacted_protected")`
//!   with zero label bytes returned.
//! - Strict `AccessibleChildren` completeness: preserves raw `HRESULT` (`S_OK` + exact count),
//!   rejects oversized child counts before allocation, validates `VARIANT` tags (`VT_I4 > 0` or
//!   `VT_DISPATCH`), and re-checks child count + window identity after iteration.
//! - Cooperative time/node/call/byte budgets; hung COM calls cannot be preempted in-process
//!   and remain bounded externally by the SMH plugin RPC timeout.

use crate::win32::RectPx;
use serde::Serialize;

pub const DEFAULT_MSAA_MAX_NODES: usize = 64;
pub const HARD_MSAA_MAX_NODES: usize = 256;
pub const DEFAULT_MSAA_MAX_CALLS: usize = 512;
pub const DEFAULT_MSAA_MAX_NAME_BYTES: usize = 256;
pub const DEFAULT_MSAA_MAX_TOTAL_NAME_BYTES: usize = 4_096;
pub const DEFAULT_MSAA_TIMEOUT_MS: u64 = 250;
pub const HARD_MSAA_TIMEOUT_MS: u64 = 5_000;

pub const MSAA_DEADLINE_CAVEAT: &str = "MSAA/COM calls are synchronous and cannot be preempted mid-call; wall-clock deadline is enforced cooperatively between calls and bounded externally by the SMH plugin RPC timeout.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyMode {
    Off,
    MsaaFallback,
    MsaaOnly,
}

impl LegacyMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::MsaaFallback => "msaa_fallback",
            Self::MsaaOnly => "msaa_only",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" | "none" | "disabled" => Ok(Self::Off),
            "msaa_fallback" | "hybrid" => Ok(Self::MsaaFallback),
            "msaa_only" | "msaa" => Ok(Self::MsaaOnly),
            other => Err(format!(
                "invalid legacy_mode '{other}': expected one of 'off', 'msaa_fallback', or 'msaa_only'"
            )),
        }
    }
}

#[derive(Debug, Clone)]
pub struct MsaaLimits {
    pub max_nodes: usize,
    pub max_calls: usize,
    pub max_name_bytes: usize,
    pub max_total_name_bytes: usize,
    pub timeout_ms: u64,
}

impl Default for MsaaLimits {
    fn default() -> Self {
        Self {
            max_nodes: DEFAULT_MSAA_MAX_NODES,
            max_calls: DEFAULT_MSAA_MAX_CALLS,
            max_name_bytes: DEFAULT_MSAA_MAX_NAME_BYTES,
            max_total_name_bytes: DEFAULT_MSAA_MAX_TOTAL_NAME_BYTES,
            timeout_ms: DEFAULT_MSAA_TIMEOUT_MS,
        }
    }
}

#[derive(Debug, Clone)]
pub struct MsaaSelector {
    pub role: Option<String>,
    pub name: Option<String>,
    pub name_contains: Option<String>,
    pub expected_bounds_px: Option<RectPx>,
    pub include_offscreen: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct MsaaNode {
    pub role: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
    pub msaa_child_id: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bounds_px: Option<RectPx>,
    pub enabled: bool,
    pub focused: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_selected: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_checked: Option<bool>,
    pub offscreen: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct MsaaUsage {
    pub target_hwnd: u64,
    pub target_pid: u32,
    pub inspected_nodes: usize,
    pub metered_calls: usize,
    pub name_bytes_read: usize,
    pub redacted_password_nodes: usize,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone)]
pub enum MsaaOutcome {
    Unique(MsaaNode),
    Ambiguous(Vec<MsaaNode>),
    NotFound,
    Unsupported { reason: String },
    Incomplete {
        reason: String,
        partial_matches: Vec<MsaaNode>,
    },
}

#[derive(Debug, Clone)]
pub struct MsaaQueryResult {
    pub outcome: MsaaOutcome,
    pub usage: MsaaUsage,
}

// MSAA oleacc.h role constants
const ROLE_SYSTEM_WINDOW: u32 = 0x09;
const ROLE_SYSTEM_CLIENT: u32 = 0x0A;
const ROLE_SYSTEM_MENUITEM: u32 = 0x0C;
const ROLE_SYSTEM_LIST: u32 = 0x21;
const ROLE_SYSTEM_LISTITEM: u32 = 0x22;
const ROLE_SYSTEM_PAGETAB: u32 = 0x25;
const ROLE_SYSTEM_STATICTEXT: u32 = 0x29;
const ROLE_SYSTEM_TEXT: u32 = 0x2A;
const ROLE_SYSTEM_PUSHBUTTON: u32 = 0x2B;
const ROLE_SYSTEM_CHECKBUTTON: u32 = 0x2C;
const ROLE_SYSTEM_RADIOBUTTON: u32 = 0x2D;

// MSAA oleacc.h state flags
const STATE_SYSTEM_UNAVAILABLE: u32 = 0x0000_0001;
const STATE_SYSTEM_SELECTED: u32 = 0x0000_0002;
const STATE_SYSTEM_FOCUSED: u32 = 0x0000_0004;
const STATE_SYSTEM_CHECKED: u32 = 0x0000_0010;
const STATE_SYSTEM_OFFSCREEN: u32 = 0x0001_0000;
const STATE_SYSTEM_SELECTABLE: u32 = 0x0020_0000;
const STATE_SYSTEM_PROTECTED: u32 = 0x2000_0000;

pub(crate) const SUPPORTED_MSAA_ROLES: &[&str] = &[
    "Window",
    "Pane",
    "MenuItem",
    "List",
    "ListItem",
    "TabItem",
    "Text",
    "Edit",
    "Button",
    "CheckBox",
    "RadioButton",
];

pub(crate) fn is_supported_msaa_role(role: &str) -> bool {
    SUPPORTED_MSAA_ROLES
        .iter()
        .any(|r| r.eq_ignore_ascii_case(role))
}

pub(crate) fn map_msaa_role(role_id: u32) -> Option<&'static str> {
    match role_id {
        ROLE_SYSTEM_WINDOW => Some("Window"),
        ROLE_SYSTEM_CLIENT => Some("Pane"),
        ROLE_SYSTEM_MENUITEM => Some("MenuItem"),
        ROLE_SYSTEM_LIST => Some("List"),
        ROLE_SYSTEM_LISTITEM => Some("ListItem"),
        ROLE_SYSTEM_PAGETAB => Some("TabItem"),
        ROLE_SYSTEM_STATICTEXT => Some("Text"),
        ROLE_SYSTEM_TEXT => Some("Edit"),
        ROLE_SYSTEM_PUSHBUTTON => Some("Button"),
        ROLE_SYSTEM_CHECKBUTTON => Some("CheckBox"),
        ROLE_SYSTEM_RADIOBUTTON => Some("RadioButton"),
        _ => None,
    }
}

pub(crate) fn bounds_from_xywh(x: i32, y: i32, w: i32, h: i32) -> Option<RectPx> {
    if w <= 0 || h <= 0 {
        return None;
    }
    let _ = (x as i64).checked_add(w as i64)?;
    let _ = (y as i64).checked_add(h as i64)?;
    Some(RectPx {
        x,
        y,
        width: w as u32,
        height: h as u32,
    })
}

pub(crate) fn node_from_state(
    role: &'static str,
    name: String,
    child_id: i32,
    state: u32,
    bounds_px: Option<RectPx>,
) -> MsaaNode {
    let is_selected = (state & (STATE_SYSTEM_SELECTABLE | STATE_SYSTEM_SELECTED) != 0)
        .then_some(state & STATE_SYSTEM_SELECTED != 0);
    let is_checked = (role == "CheckBox" || role == "RadioButton" || state & STATE_SYSTEM_CHECKED != 0)
        .then_some(state & STATE_SYSTEM_CHECKED != 0);
    MsaaNode {
        role: role.to_string(),
        name,
        msaa_child_id: child_id,
        bounds_px,
        enabled: state & STATE_SYSTEM_UNAVAILABLE == 0,
        focused: state & STATE_SYSTEM_FOCUSED != 0,
        is_selected,
        is_checked,
        offscreen: state & STATE_SYSTEM_OFFSCREEN != 0,
    }
}

fn node_matches_selector(node: &MsaaNode, sel: &MsaaSelector) -> bool {
    if !sel.include_offscreen && node.offscreen {
        return false;
    }
    if let Some(ref role) = sel.role {
        if !node.role.eq_ignore_ascii_case(role) {
            return false;
        }
    }
    if let Some(ref exact_name) = sel.name {
        if node.name.trim() != exact_name.as_str() {
            return false;
        }
    }
    if let Some(ref needle) = sel.name_contains {
        if !node
            .name
            .to_ascii_lowercase()
            .contains(&needle.to_ascii_lowercase())
        {
            return false;
        }
    }
    if let Some(ref expected_bounds) = sel.expected_bounds_px {
        if node.bounds_px.as_ref() != Some(expected_bounds) {
            return false;
        }
    }
    true
}

#[cfg(windows)]
#[allow(clippy::upper_case_acronyms)]
mod win_impl {
    use super::*;
    use std::ffi::c_void;
    use std::ptr;
    use std::time::{Duration, Instant};

    type HRESULT = i32;
    type BOOL = i32;
    type HWND = *mut c_void;

    const S_OK: HRESULT = 0;
    const S_FALSE: HRESULT = 1;
    const E_NOTIMPL: HRESULT = -2147467263; // 0x80004001
    const E_NOINTERFACE: HRESULT = -2147467262; // 0x80004002
    const RPC_E_CHANGED_MODE: HRESULT = -2147417850; // 0x80010106
    const COINIT_MULTITHREADED: u32 = 0x0;

    const OBJID_CLIENT: u32 = 0xFFFF_FFFC;
    const CHILDID_SELF: i32 = 0;
    const VT_I4: u16 = 3;
    const VT_DISPATCH: u16 = 9;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    // IID_IAccessible = {618736E0-3C3D-11CF-810C-00AA00389B71}
    const IID_IACCESSIBLE: Guid = Guid {
        data1: 0x6187_36e0,
        data2: 0x3c3d,
        data3: 0x11cf,
        data4: [0x81, 0x0c, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71],
    };

    /// Win64/Win32 COM VARIANT (24 bytes on x86_64, 16 bytes on x86).
    #[repr(C)]
    #[derive(Default)]
    struct RawVariant {
        vt: u16,
        reserved1: u16,
        reserved2: u16,
        reserved3: u16,
        data: [usize; 2],
    }

    impl RawVariant {
        fn as_i4(&self) -> Option<i32> {
            if self.vt == VT_I4 {
                Some(self.data[0] as i32)
            } else {
                None
            }
        }

        fn as_dispatch(&self) -> Option<*mut c_void> {
            if self.vt == VT_DISPATCH {
                let p = self.data[0] as *mut c_void;
                if p.is_null() {
                    None
                } else {
                    Some(p)
                }
            } else {
                None
            }
        }
    }

    impl Drop for RawVariant {
        fn drop(&mut self) {
            if self.vt != 0 {
                unsafe {
                    let _ = VariantClear(self as *mut RawVariant);
                }
            }
        }
    }

    /// Non-owning by-value VT_I4 VARIANT argument for IAccessible methods.
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ChildIdArg {
        vt: u16,
        reserved1: u16,
        reserved2: u16,
        reserved3: u16,
        data: [usize; 2],
    }

    impl ChildIdArg {
        fn new(id: i32) -> Self {
            Self {
                vt: VT_I4,
                reserved1: 0,
                reserved2: 0,
                reserved3: 0,
                data: [id as u32 as usize, 0],
            }
        }
    }

    struct ComGuard {
        should_uninit: bool,
    }

    impl ComGuard {
        fn enter() -> Result<Self, HRESULT> {
            let hr = unsafe { CoInitializeEx(ptr::null_mut(), COINIT_MULTITHREADED) };
            if hr == S_OK || hr == S_FALSE {
                Ok(Self {
                    should_uninit: true,
                })
            } else if hr == RPC_E_CHANGED_MODE {
                Ok(Self {
                    should_uninit: false,
                })
            } else {
                Err(hr)
            }
        }
    }

    impl Drop for ComGuard {
        fn drop(&mut self) {
            if self.should_uninit {
                unsafe { CoUninitialize() };
            }
        }
    }

    struct ComObj(*mut c_void);

    impl ComObj {
        fn as_ptr(&self) -> *mut c_void {
            self.0
        }

        unsafe fn vtbl(&self) -> *const *const c_void {
            *(self.0 as *const *const *const c_void)
        }
    }

    impl Drop for ComObj {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let release: extern "system" fn(*mut c_void) -> u32 =
                        std::mem::transmute(*self.vtbl().add(2));
                    let _ = release(self.0);
                }
            }
        }
    }

    struct BstrGuard(*mut u16);

    impl Drop for BstrGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { SysFreeString(self.0) };
            }
        }
    }

    #[link(name = "ole32")]
    extern "system" {
        fn CoInitializeEx(pv_reserved: *mut c_void, dw_coinit: u32) -> HRESULT;
        fn CoUninitialize();
    }

    #[link(name = "oleaut32")]
    extern "system" {
        fn VariantClear(pvarg: *mut RawVariant) -> HRESULT;
        fn SysStringLen(pbstr: *mut u16) -> u32;
        fn SysFreeString(bstr: *mut u16);
    }

    #[link(name = "oleacc")]
    extern "system" {
        fn AccessibleObjectFromWindow(
            hwnd: HWND,
            dw_id: u32,
            riid: *const Guid,
            ppv_object: *mut *mut c_void,
        ) -> HRESULT;
        fn AccessibleChildren(
            pacc_container: *mut c_void,
            ichild_start: i32,
            cchildren: i32,
            rgvar_children: *mut RawVariant,
            pc_obtained: *mut i32,
        ) -> HRESULT;
    }

    #[link(name = "user32")]
    extern "system" {
        fn IsWindow(hwnd: HWND) -> BOOL;
        fn IsChild(hwnd_parent: HWND, hwnd: HWND) -> BOOL;
        fn GetWindowThreadProcessId(hwnd: HWND, lpdw_process_id: *mut u32) -> u32;
    }

    fn verify_window_owner(
        parent_hwnd: u64,
        control_hwnd: u64,
        expected_pid: u32,
    ) -> Result<u32, &'static str> {
        if parent_hwnd == 0 || control_hwnd == 0 || expected_pid == 0 {
            return Err("invalid_target");
        }
        let p_raw = parent_hwnd as usize as HWND;
        let c_raw = control_hwnd as usize as HWND;
        unsafe {
            if IsWindow(p_raw) == 0 || IsWindow(c_raw) == 0 {
                return Err("stale_target");
            }
            let mut p_pid: u32 = 0;
            let p_tid = GetWindowThreadProcessId(p_raw, &mut p_pid);
            if p_tid == 0 || p_pid != expected_pid {
                return Err("stale_target");
            }
            if control_hwnd != parent_hwnd {
                if IsChild(p_raw, c_raw) == 0 {
                    return Err("control_hwnd_not_child_of_target");
                }
                let mut c_pid: u32 = 0;
                let c_tid = GetWindowThreadProcessId(c_raw, &mut c_pid);
                if c_tid == 0 || c_pid != expected_pid {
                    return Err("stale_target");
                }
                Ok(c_tid)
            } else {
                Ok(p_tid)
            }
        }
    }

    struct Budget {
        start: Instant,
        deadline: Duration,
        max_nodes: usize,
        max_calls: usize,
        max_name_bytes: usize,
        max_total_name_bytes: usize,
        inspected_nodes: usize,
        metered_calls: usize,
        name_bytes_read: usize,
        redacted_password_nodes: usize,
    }

    impl Budget {
        fn new(limits: &MsaaLimits) -> Self {
            Self {
                start: Instant::now(),
                deadline: Duration::from_millis(limits.timeout_ms),
                max_nodes: limits.max_nodes,
                max_calls: limits.max_calls,
                max_name_bytes: limits.max_name_bytes,
                max_total_name_bytes: limits.max_total_name_bytes,
                inspected_nodes: 0,
                metered_calls: 0,
                name_bytes_read: 0,
                redacted_password_nodes: 0,
            }
        }

        fn check_time(&self) -> Result<(), String> {
            if self.start.elapsed() >= self.deadline {
                Err("timeout_exceeded".into())
            } else {
                Ok(())
            }
        }

        fn charge_call(&mut self) -> Result<(), String> {
            self.check_time()?;
            if self.metered_calls >= self.max_calls {
                return Err("call_budget_exceeded".into());
            }
            self.metered_calls += 1;
            Ok(())
        }

        fn charge_node(&mut self) -> Result<(), String> {
            self.check_time()?;
            if self.inspected_nodes >= self.max_nodes {
                return Err("node_budget_exceeded".into());
            }
            self.inspected_nodes += 1;
            Ok(())
        }

        fn remaining_nodes(&self) -> usize {
            self.max_nodes.saturating_sub(self.inspected_nodes)
        }
    }

    fn get_child_count(acc: &ComObj, budget: &mut Budget) -> Result<usize, String> {
        budget.charge_call()?;
        let mut count: i32 = -1;
        let hr = unsafe {
            let f: extern "system" fn(*mut c_void, *mut i32) -> HRESULT =
                std::mem::transmute(*acc.vtbl().add(8));
            f(acc.as_ptr(), &mut count)
        };
        if hr != S_OK {
            return Err(format!("provider_error(0x{:08x})", hr as u32));
        }
        usize::try_from(count).map_err(|_| "malformed_child_count".to_string())
    }

    fn inspect_one(
        acc: &ComObj,
        child_id: i32,
        selector: &MsaaSelector,
        budget: &mut Budget,
        matches: &mut Vec<MsaaNode>,
    ) -> Result<(), String> {
        budget.charge_node()?;
        let arg = ChildIdArg::new(child_id);

        // 1. Read state FIRST so STATE_SYSTEM_PROTECTED fails closed before any name read.
        budget.charge_call()?;
        let mut state_var = RawVariant::default();
        let hr_state = unsafe {
            let f: extern "system" fn(*mut c_void, ChildIdArg, *mut RawVariant) -> HRESULT =
                std::mem::transmute(*acc.vtbl().add(14));
            f(acc.as_ptr(), arg, &mut state_var)
        };
        if hr_state != S_OK {
            return Err(format!("provider_error(0x{:08x})", hr_state as u32));
        }
        let state = state_var
            .as_i4()
            .ok_or_else(|| "malformed_state_variant".to_string())? as u32;
        if state & STATE_SYSTEM_PROTECTED != 0 {
            budget.redacted_password_nodes += 1;
            return Err("redacted_protected".into());
        }

        // 2. Read role.
        budget.charge_call()?;
        let mut role_var = RawVariant::default();
        let hr_role = unsafe {
            let f: extern "system" fn(*mut c_void, ChildIdArg, *mut RawVariant) -> HRESULT =
                std::mem::transmute(*acc.vtbl().add(13));
            f(acc.as_ptr(), arg, &mut role_var)
        };
        if hr_role != S_OK {
            return Err(format!("provider_error(0x{:08x})", hr_role as u32));
        }
        let role_id = role_var
            .as_i4()
            .ok_or_else(|| "malformed_role_variant".to_string())? as u32;
        let Some(role_name) = map_msaa_role(role_id) else {
            return Ok(());
        };
        if let Some(ref wanted_role) = selector.role {
            if !role_name.eq_ignore_ascii_case(wanted_role) {
                return Ok(());
            }
        }

        // 3. Read name (bounded UTF-16 & UTF-8 bytes; never call get_accValue).
        budget.charge_call()?;
        let mut name_bstr: *mut u16 = ptr::null_mut();
        let hr_name = unsafe {
            let f: extern "system" fn(*mut c_void, ChildIdArg, *mut *mut u16) -> HRESULT =
                std::mem::transmute(*acc.vtbl().add(10));
            f(acc.as_ptr(), arg, &mut name_bstr)
        };
        let _bstr_guard = BstrGuard(name_bstr);
        let name = if hr_name == S_OK && !name_bstr.is_null() {
            let u16_len = unsafe { SysStringLen(name_bstr) } as usize;
            if u16_len > budget.max_name_bytes {
                return Err("name_budget_exceeded".into());
            }
            let slice = unsafe { std::slice::from_raw_parts(name_bstr, u16_len) };
            let s = String::from_utf16(slice).map_err(|_| "malformed_utf16_name".to_string())?;
            if s.len() > budget.max_name_bytes
                || budget.name_bytes_read.saturating_add(s.len()) > budget.max_total_name_bytes
            {
                return Err("name_budget_exceeded".into());
            }
            budget.name_bytes_read += s.len();
            s
        } else if hr_name == S_FALSE || (hr_name == S_OK && name_bstr.is_null()) {
            String::new()
        } else {
            return Err(format!("provider_error(0x{:08x})", hr_name as u32));
        };

        // 4. Read physical screen location.
        budget.charge_call()?;
        let (mut x, mut y, mut w, mut h) = (0i32, 0i32, 0i32, 0i32);
        let hr_loc = unsafe {
            let f: extern "system" fn(
                *mut c_void,
                *mut i32,
                *mut i32,
                *mut i32,
                *mut i32,
                ChildIdArg,
            ) -> HRESULT = std::mem::transmute(*acc.vtbl().add(22));
            f(acc.as_ptr(), &mut x, &mut y, &mut w, &mut h, arg)
        };
        let bounds_px = match hr_loc {
            S_OK => bounds_from_xywh(x, y, w, h),
            S_FALSE | E_NOTIMPL => None,
            _ => return Err(format!("provider_error(0x{:08x})", hr_loc as u32)),
        };

        let node = node_from_state(role_name, name, child_id, state, bounds_px);
        if node_matches_selector(&node, selector) {
            matches.push(node);
        }
        Ok(())
    }

    pub(super) fn query_msaa_native(
        parent_hwnd: u64,
        control_hwnd: u64,
        expected_pid: u32,
        selector: &MsaaSelector,
        limits: &MsaaLimits,
    ) -> MsaaQueryResult {
        let mut budget = Budget::new(limits);
        let make_usage = |b: &Budget| MsaaUsage {
            target_hwnd: control_hwnd,
            target_pid: expected_pid,
            inspected_nodes: b.inspected_nodes,
            metered_calls: b.metered_calls,
            name_bytes_read: b.name_bytes_read,
            redacted_password_nodes: b.redacted_password_nodes,
            elapsed_ms: b.start.elapsed().as_millis() as u64,
        };

        let initial_tid = match verify_window_owner(parent_hwnd, control_hwnd, expected_pid) {
            Ok(tid) => tid,
            Err(reason) => {
                return MsaaQueryResult {
                    outcome: MsaaOutcome::Incomplete {
                        reason: reason.to_string(),
                        partial_matches: Vec::new(),
                    },
                    usage: make_usage(&budget),
                };
            }
        };

        let _com = match ComGuard::enter() {
            Ok(g) => g,
            Err(hr) => {
                return MsaaQueryResult {
                    outcome: MsaaOutcome::Incomplete {
                        reason: format!("com_init_failed(0x{:08x})", hr as u32),
                        partial_matches: Vec::new(),
                    },
                    usage: make_usage(&budget),
                };
            }
        };

        if let Err(reason) = budget.charge_call() {
            return MsaaQueryResult {
                outcome: MsaaOutcome::Incomplete {
                    reason,
                    partial_matches: Vec::new(),
                },
                usage: make_usage(&budget),
            };
        }

        let mut raw_acc: *mut c_void = ptr::null_mut();
        let hr_root = unsafe {
            AccessibleObjectFromWindow(
                control_hwnd as usize as HWND,
                OBJID_CLIENT,
                &IID_IACCESSIBLE,
                &mut raw_acc,
            )
        };
        if hr_root == E_NOINTERFACE || hr_root == E_NOTIMPL {
            return MsaaQueryResult {
                outcome: MsaaOutcome::Unsupported {
                    reason: format!("no_iaccessible_interface(0x{:08x})", hr_root as u32),
                },
                usage: make_usage(&budget),
            };
        }
        if hr_root != S_OK || raw_acc.is_null() {
            return MsaaQueryResult {
                outcome: MsaaOutcome::Incomplete {
                    reason: format!("accessible_object_failed(0x{:08x})", hr_root as u32),
                    partial_matches: Vec::new(),
                },
                usage: make_usage(&budget),
            };
        }
        let root = ComObj(raw_acc);

        let mut matches: Vec<MsaaNode> = Vec::new();
        if let Err(reason) = inspect_one(&root, CHILDID_SELF, selector, &mut budget, &mut matches) {
            let partial_matches = if reason == "redacted_protected" {
                Vec::new()
            } else {
                matches
            };
            return MsaaQueryResult {
                outcome: MsaaOutcome::Incomplete {
                    reason,
                    partial_matches,
                },
                usage: make_usage(&budget),
            };
        }

        let count = match get_child_count(&root, &mut budget) {
            Ok(c) => c,
            Err(reason) => {
                return MsaaQueryResult {
                    outcome: MsaaOutcome::Incomplete {
                        reason,
                        partial_matches: matches,
                    },
                    usage: make_usage(&budget),
                };
            }
        };

        if count > budget.remaining_nodes() {
            return MsaaQueryResult {
                outcome: MsaaOutcome::Incomplete {
                    reason: "node_budget_exceeded".into(),
                    partial_matches: matches,
                },
                usage: make_usage(&budget),
            };
        }

        if count > 0 {
            if let Err(reason) = budget.charge_call() {
                return MsaaQueryResult {
                    outcome: MsaaOutcome::Incomplete {
                        reason,
                        partial_matches: matches,
                    },
                    usage: make_usage(&budget),
                };
            }
            let mut vars: Vec<RawVariant> = (0..count).map(|_| RawVariant::default()).collect();
            let mut obtained: i32 = 0;
            let hr_enum = unsafe {
                AccessibleChildren(
                    root.as_ptr(),
                    0,
                    count as i32,
                    vars.as_mut_ptr(),
                    &mut obtained,
                )
            };
            if hr_enum != S_OK || usize::try_from(obtained).ok() != Some(count) {
                return MsaaQueryResult {
                    outcome: MsaaOutcome::Incomplete {
                        reason: if hr_enum == S_FALSE || hr_enum == S_OK {
                            "short_read".into()
                        } else {
                            format!("provider_error(0x{:08x})", hr_enum as u32)
                        },
                        partial_matches: matches,
                    },
                    usage: make_usage(&budget),
                };
            }

            for var in &vars {
                let step_res = if let Some(cid) = var.as_i4() {
                    if cid <= 0 {
                        Err("malformed_child_id".into())
                    } else {
                        inspect_one(&root, cid, selector, &mut budget, &mut matches)
                    }
                } else if let Some(disp_ptr) = var.as_dispatch() {
                    budget.charge_call().and_then(|()| {
                        let mut child_acc_raw: *mut c_void = ptr::null_mut();
                        let hr_qi = unsafe {
                            let vtbl = *(disp_ptr as *const *const *const c_void);
                            let qi: extern "system" fn(
                                *mut c_void,
                                *const Guid,
                                *mut *mut c_void,
                            ) -> HRESULT = std::mem::transmute(*vtbl);
                            qi(disp_ptr, &IID_IACCESSIBLE, &mut child_acc_raw)
                        };
                        if hr_qi != S_OK || child_acc_raw.is_null() {
                            return Err(format!("provider_error(0x{:08x})", hr_qi as u32));
                        }
                        let child_acc = ComObj(child_acc_raw);
                        inspect_one(&child_acc, CHILDID_SELF, selector, &mut budget, &mut matches)
                    })
                } else {
                    Err("malformed_child_variant".into())
                };
                if let Err(reason) = step_res {
                    let partial_matches = if reason == "redacted_protected" {
                        Vec::new()
                    } else {
                        matches
                    };
                    return MsaaQueryResult {
                        outcome: MsaaOutcome::Incomplete {
                            reason,
                            partial_matches,
                        },
                        usage: make_usage(&budget),
                    };
                }
            }

            match get_child_count(&root, &mut budget) {
                Ok(after_count) if after_count == count => {}
                Ok(_) => {
                    return MsaaQueryResult {
                        outcome: MsaaOutcome::Incomplete {
                            reason: "tree_changed_during_scan".into(),
                            partial_matches: matches,
                        },
                        usage: make_usage(&budget),
                    };
                }
                Err(reason) => {
                    return MsaaQueryResult {
                        outcome: MsaaOutcome::Incomplete {
                            reason,
                            partial_matches: matches,
                        },
                        usage: make_usage(&budget),
                    };
                }
            }
        }

        // Re-verify target window/control ownership and thread identity after scan.
        match verify_window_owner(parent_hwnd, control_hwnd, expected_pid) {
            Ok(tid_after) if tid_after == initial_tid => {}
            _ => {
                return MsaaQueryResult {
                    outcome: MsaaOutcome::Incomplete {
                        reason: "stale_target".into(),
                        partial_matches: matches,
                    },
                    usage: make_usage(&budget),
                };
            }
        }

        let outcome = match matches.len() {
            0 => MsaaOutcome::NotFound,
            1 => MsaaOutcome::Unique(matches.remove(0)),
            _ => MsaaOutcome::Ambiguous(matches),
        };
        MsaaQueryResult {
            outcome,
            usage: make_usage(&budget),
        }
    }
}

pub fn query_msaa_control(
    parent_hwnd: u64,
    control_hwnd: u64,
    expected_pid: u32,
    selector: &MsaaSelector,
    limits: &MsaaLimits,
) -> MsaaQueryResult {
    if let Some(ref role) = selector.role {
        if !is_supported_msaa_role(role) {
            return MsaaQueryResult {
                outcome: MsaaOutcome::Unsupported {
                    reason: format!("unsupported_msaa_role({role})"),
                },
                usage: MsaaUsage {
                    target_hwnd: control_hwnd,
                    target_pid: expected_pid,
                    inspected_nodes: 0,
                    metered_calls: 0,
                    name_bytes_read: 0,
                    redacted_password_nodes: 0,
                    elapsed_ms: 0,
                },
            };
        }
    }
    #[cfg(windows)]
    {
        win_impl::query_msaa_native(parent_hwnd, control_hwnd, expected_pid, selector, limits)
    }
    #[cfg(not(windows))]
    {
        let _ = (parent_hwnd, selector, limits);
        MsaaQueryResult {
            outcome: MsaaOutcome::Unsupported {
                reason: "non_windows_host".into(),
            },
            usage: MsaaUsage {
                target_hwnd: control_hwnd,
                target_pid: expected_pid,
                inspected_nodes: 0,
                metered_calls: 0,
                name_bytes_read: 0,
                redacted_password_nodes: 0,
                elapsed_ms: 0,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_mode_parsing_and_default_semantics() {
        assert_eq!(LegacyMode::parse("off").unwrap(), LegacyMode::Off);
        assert_eq!(
            LegacyMode::parse("msaa_fallback").unwrap(),
            LegacyMode::MsaaFallback
        );
        assert_eq!(LegacyMode::parse("msaa_only").unwrap(), LegacyMode::MsaaOnly);
        assert!(LegacyMode::parse("invalid").is_err());
    }

    #[test]
    fn step55a_unsupported_role_returns_unsupported_and_never_not_found() {
        assert!(is_supported_msaa_role("Button"));
        assert!(is_supported_msaa_role("listitem"));
        assert!(!is_supported_msaa_role("ComboBox"));
        assert!(!is_supported_msaa_role("TreeItem"));

        let res = query_msaa_control(
            1,
            1,
            1,
            &MsaaSelector {
                role: Some("ComboBox".into()),
                name: Some("Items".into()),
                name_contains: None,
                expected_bounds_px: None,
                include_offscreen: false,
            },
            &MsaaLimits::default(),
        );
        assert!(matches!(
            res.outcome,
            MsaaOutcome::Unsupported { ref reason } if reason == "unsupported_msaa_role(ComboBox)"
        ));
        assert_eq!(res.usage.metered_calls, 0);
        assert_eq!(res.usage.inspected_nodes, 0);
    }

    #[test]
    fn msaa_state_distinguishes_selected_checked_and_negative_bounds() {
        let b = bounds_from_xywh(-1890, -24, 150, 36).unwrap();
        assert_eq!(b.x, -1890);
        assert_eq!(b.y, -24);
        assert_eq!(b.width, 150);
        assert_eq!(b.height, 36);
        assert!(bounds_from_xywh(0, 0, 0, 10).is_none());
        assert!(bounds_from_xywh(0, 0, -5, 10).is_none());

        let cb = node_from_state(
            "CheckBox",
            "Agree".into(),
            0,
            STATE_SYSTEM_CHECKED | STATE_SYSTEM_UNAVAILABLE,
            None,
        );
        assert_eq!(cb.is_selected, None);
        assert_eq!(cb.is_checked, Some(true));
        assert!(!cb.enabled);

        let li = node_from_state(
            "ListItem",
            "Archive".into(),
            1,
            STATE_SYSTEM_SELECTABLE | STATE_SYSTEM_SELECTED,
            Some(b),
        );
        assert_eq!(li.is_selected, Some(true));
        assert_eq!(li.is_checked, None);
        assert!(li.enabled);
    }

    #[cfg(windows)]
    #[allow(clippy::upper_case_acronyms)]
    mod native_fixture_tests {
        use super::*;
        use std::ffi::c_void;
        use std::ptr;
        use std::sync::mpsc;
        use std::thread;
        use std::time::Instant;

        type HWND = *mut c_void;
        type HINSTANCE = *mut c_void;
        type HMENU = *mut c_void;
        type ATOM = u16;
        type LRESULT = isize;
        type WPARAM = usize;
        type LPARAM = isize;
        type BOOL = i32;

        const WS_POPUP: u32 = 0x8000_0000;
        const WS_CHILD: u32 = 0x4000_0000;
        const WS_VISIBLE: u32 = 0x1000_0000;
        const ES_PASSWORD: u32 = 0x0020;
        const LB_ADDSTRING: u32 = 0x0180;
        const LB_SETCURSEL: u32 = 0x0186;
        const WM_QUIT: u32 = 0x0012;

        #[repr(C)]
        struct WndClassW {
            style: u32,
            lpfn_wnd_proc: extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT,
            cb_cls_extra: i32,
            cb_wnd_extra: i32,
            h_instance: HINSTANCE,
            h_icon: *mut c_void,
            h_cursor: *mut c_void,
            hbr_background: *mut c_void,
            lpsz_menu_name: *const u16,
            lpsz_class_name: *const u16,
        }

        #[repr(C)]
        struct Msg {
            hwnd: HWND,
            message: u32,
            wparam: WPARAM,
            lparam: LPARAM,
            time: u32,
            pt_x: i32,
            pt_y: i32,
        }

        #[link(name = "kernel32")]
        extern "system" {
            fn GetModuleHandleW(lp_module_name: *const u16) -> HINSTANCE;
        }

        #[link(name = "user32")]
        extern "system" {
            fn RegisterClassW(lp_wnd_class: *const WndClassW) -> ATOM;
            fn UnregisterClassW(lp_class_name: *const u16, h_instance: HINSTANCE) -> BOOL;
            fn DefWindowProcW(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT;
            fn CreateWindowExW(
                dw_ex_style: u32,
                lp_class_name: *const u16,
                lp_window_name: *const u16,
                dw_style: u32,
                x: i32,
                y: i32,
                n_width: i32,
                n_height: i32,
                hwnd_parent: HWND,
                h_menu: HMENU,
                h_instance: HINSTANCE,
                lp_param: *mut c_void,
            ) -> HWND;
            fn DestroyWindow(hwnd: HWND) -> BOOL;
            fn SendMessageW(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT;
            fn GetMessageW(
                lp_msg: *mut Msg,
                hwnd: HWND,
                w_msg_filter_min: u32,
                w_msg_filter_max: u32,
            ) -> BOOL;
            fn TranslateMessage(lp_msg: *const Msg) -> BOOL;
            fn DispatchMessageW(lp_msg: *const Msg) -> LRESULT;
            fn PostThreadMessageW(
                id_thread: u32,
                msg: u32,
                wparam: WPARAM,
                lparam: LPARAM,
            ) -> BOOL;
        }

        #[link(name = "kernel32")]
        extern "system" {
            fn GetCurrentThreadId() -> u32;
        }

        extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
            unsafe { DefWindowProcW(hwnd, msg, wp, lp) }
        }

        fn wide(s: &str) -> Vec<u16> {
            s.encode_utf16().chain(std::iter::once(0)).collect()
        }

        struct FixtureHandles {
            parent_hwnd: u64,
            button_hwnd: u64,
            list_hwnd: u64,
            dup_list_hwnd: u64,
            password_hwnd: u64,
            pid: u32,
        }

        fn run_with_hidden_fixture<F>(worker: F)
        where
            F: FnOnce(FixtureHandles) + Send + 'static,
        {
            let (ready_tx, ready_rx) = mpsc::channel::<(FixtureHandles, u32)>();
            let ui_thread = thread::spawn(move || unsafe {
                let hinst = GetModuleHandleW(ptr::null());
                let cls_name = wide(&format!(
                    "SmhMsaaFixture_{}_{}",
                    std::process::id(),
                    GetCurrentThreadId()
                ));
                let wc = WndClassW {
                    style: 0,
                    lpfn_wnd_proc: wnd_proc,
                    cb_cls_extra: 0,
                    cb_wnd_extra: 0,
                    h_instance: hinst,
                    h_icon: ptr::null_mut(),
                    h_cursor: ptr::null_mut(),
                    hbr_background: ptr::null_mut(),
                    lpsz_menu_name: ptr::null(),
                    lpsz_class_name: cls_name.as_ptr(),
                };
                let atom = RegisterClassW(&wc);
                assert_ne!(atom, 0, "RegisterClassW failed");

                // Never-shown popup parent (no WS_VISIBLE, no focus steal).
                let parent = CreateWindowExW(
                    0,
                    cls_name.as_ptr(),
                    wide("SMH Hidden MSAA Fixture").as_ptr(),
                    WS_POPUP,
                    10,
                    10,
                    320,
                    260,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    hinst,
                    ptr::null_mut(),
                );
                assert!(!parent.is_null());

                let btn = CreateWindowExW(
                    0,
                    wide("BUTTON").as_ptr(),
                    wide("Run").as_ptr(),
                    WS_CHILD | WS_VISIBLE,
                    10,
                    10,
                    100,
                    30,
                    parent,
                    ptr::null_mut(),
                    hinst,
                    ptr::null_mut(),
                );
                let lb = CreateWindowExW(
                    0,
                    wide("LISTBOX").as_ptr(),
                    ptr::null(),
                    WS_CHILD | WS_VISIBLE,
                    10,
                    50,
                    220,
                    80,
                    parent,
                    ptr::null_mut(),
                    hinst,
                    ptr::null_mut(),
                );
                for item in ["Archive", "Inbox", "Drafts"] {
                    let w = wide(item);
                    SendMessageW(lb, LB_ADDSTRING, 0, w.as_ptr() as LPARAM);
                }
                SendMessageW(lb, LB_SETCURSEL, 0, 0);

                let dup_lb = CreateWindowExW(
                    0,
                    wide("LISTBOX").as_ptr(),
                    ptr::null(),
                    WS_CHILD | WS_VISIBLE,
                    10,
                    140,
                    220,
                    60,
                    parent,
                    ptr::null_mut(),
                    hinst,
                    ptr::null_mut(),
                );
                for item in ["Duplicate", "Duplicate"] {
                    let w = wide(item);
                    SendMessageW(dup_lb, LB_ADDSTRING, 0, w.as_ptr() as LPARAM);
                }

                let pwd = CreateWindowExW(
                    0,
                    wide("EDIT").as_ptr(),
                    wide("not-public").as_ptr(),
                    WS_CHILD | WS_VISIBLE | ES_PASSWORD,
                    10,
                    210,
                    180,
                    24,
                    parent,
                    ptr::null_mut(),
                    hinst,
                    ptr::null_mut(),
                );

                let ui_tid = GetCurrentThreadId();
                ready_tx
                    .send((
                        FixtureHandles {
                            parent_hwnd: parent as usize as u64,
                            button_hwnd: btn as usize as u64,
                            list_hwnd: lb as usize as u64,
                            dup_list_hwnd: dup_lb as usize as u64,
                            password_hwnd: pwd as usize as u64,
                            pid: std::process::id(),
                        },
                        ui_tid,
                    ))
                    .unwrap();

                let mut msg = Msg {
                    hwnd: ptr::null_mut(),
                    message: 0,
                    wparam: 0,
                    lparam: 0,
                    time: 0,
                    pt_x: 0,
                    pt_y: 0,
                };
                while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
                DestroyWindow(parent);
                UnregisterClassW(cls_name.as_ptr(), hinst);
            });

            let (handles, ui_tid) = ready_rx.recv().unwrap();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                worker(handles);
            }));
            unsafe {
                PostThreadMessageW(ui_tid, WM_QUIT, 0, 0);
            }
            let _ = ui_thread.join();
            if let Err(payload) = result {
                std::panic::resume_unwind(payload);
            }
        }

        #[test]
        fn native_msaa_recovers_hidden_listbox_and_enforces_safety_invariants() {
            run_with_hidden_fixture(|h| {
                let limits = MsaaLimits::default();

                // 1. Selected row in hidden LISTBOX -> Unique + is_selected == Some(true)
                let res = query_msaa_control(
                    h.parent_hwnd,
                    h.list_hwnd,
                    h.pid,
                    &MsaaSelector {
                        role: Some("ListItem".into()),
                        name: Some("Archive".into()),
                        name_contains: None,
                        expected_bounds_px: None,
                        include_offscreen: true,
                    },
                    &limits,
                );
                match res.outcome {
                    MsaaOutcome::Unique(n) => {
                        assert_eq!(n.role, "ListItem");
                        assert_eq!(n.name, "Archive");
                        assert_eq!(n.is_selected, Some(true));
                        assert_eq!(n.msaa_child_id, 1);
                    }
                    other => panic!("expected Unique Archive ListItem, got {other:?}"),
                }

                // 2. Ordinary BUTTON control -> Unique
                let btn_res = query_msaa_control(
                    h.parent_hwnd,
                    h.button_hwnd,
                    h.pid,
                    &MsaaSelector {
                        role: Some("Button".into()),
                        name: Some("Run".into()),
                        name_contains: None,
                        expected_bounds_px: None,
                        include_offscreen: true,
                    },
                    &limits,
                );
                assert!(matches!(btn_res.outcome, MsaaOutcome::Unique(ref n) if n.name == "Run"));

                // 3. Absent item -> NotFound (zero false positives)
                let absent_res = query_msaa_control(
                    h.parent_hwnd,
                    h.list_hwnd,
                    h.pid,
                    &MsaaSelector {
                        role: Some("ListItem".into()),
                        name: Some("AbsentRow".into()),
                        name_contains: None,
                        expected_bounds_px: None,
                        include_offscreen: true,
                    },
                    &limits,
                );
                assert!(matches!(absent_res.outcome, MsaaOutcome::NotFound));

                // 4. Duplicate items -> Ambiguous
                let dup_res = query_msaa_control(
                    h.parent_hwnd,
                    h.dup_list_hwnd,
                    h.pid,
                    &MsaaSelector {
                        role: Some("ListItem".into()),
                        name: Some("Duplicate".into()),
                        name_contains: None,
                        expected_bounds_px: None,
                        include_offscreen: true,
                    },
                    &limits,
                );
                match dup_res.outcome {
                    MsaaOutcome::Ambiguous(items) => assert_eq!(items.len(), 2),
                    other => panic!("expected Ambiguous(2), got {other:?}"),
                }

                // 5. Protected ES_PASSWORD edit -> Incomplete("redacted_protected") + 0 label bytes
                let pwd_res = query_msaa_control(
                    h.parent_hwnd,
                    h.password_hwnd,
                    h.pid,
                    &MsaaSelector {
                        role: Some("Edit".into()),
                        name: None,
                        name_contains: None,
                        expected_bounds_px: None,
                        include_offscreen: true,
                    },
                    &limits,
                );
                match pwd_res.outcome {
                    MsaaOutcome::Incomplete { ref reason, .. } => {
                        assert_eq!(reason, "redacted_protected");
                        assert_eq!(pwd_res.usage.redacted_password_nodes, 1);
                        assert_eq!(pwd_res.usage.name_bytes_read, 0);
                    }
                    other => panic!("expected Incomplete(redacted_protected), got {other:?}"),
                }

                // 6. Node cap exceeded before child allocation -> Incomplete("node_budget_exceeded")
                let tight_limits = MsaaLimits {
                    max_nodes: 2,
                    ..MsaaLimits::default()
                };
                let cap_res = query_msaa_control(
                    h.parent_hwnd,
                    h.list_hwnd,
                    h.pid,
                    &MsaaSelector {
                        role: Some("ListItem".into()),
                        name: Some("Archive".into()),
                        name_contains: None,
                        expected_bounds_px: None,
                        include_offscreen: true,
                    },
                    &tight_limits,
                );
                assert!(matches!(
                    cap_res.outcome,
                    MsaaOutcome::Incomplete { ref reason, .. } if reason == "node_budget_exceeded"
                ));

                // 7. Wrong PID -> Incomplete("stale_target")
                let bad_pid = query_msaa_control(
                    h.parent_hwnd,
                    h.list_hwnd,
                    h.pid.wrapping_add(9999),
                    &MsaaSelector {
                        role: Some("ListItem".into()),
                        name: Some("Archive".into()),
                        name_contains: None,
                        expected_bounds_px: None,
                        include_offscreen: true,
                    },
                    &limits,
                );
                assert!(matches!(
                    bad_pid.outcome,
                    MsaaOutcome::Incomplete { ref reason, .. } if reason == "stale_target"
                ));
            });
        }

        #[test]
        #[ignore = "Manual STEP-54A native MSAA latency benchmark on hidden self-owned Win32 controls"]
        fn bench_step54a_native_msaa_latency() {
            run_with_hidden_fixture(|h| {
                let limits = MsaaLimits::default();
                let sel_list = MsaaSelector {
                    role: Some("ListItem".into()),
                    name: Some("Archive".into()),
                    name_contains: None,
                    expected_bounds_px: None,
                    include_offscreen: true,
                };
                let sel_btn = MsaaSelector {
                    role: Some("Button".into()),
                    name: Some("Run".into()),
                    name_contains: None,
                    expected_bounds_px: None,
                    include_offscreen: true,
                };

                // Warmup 1
                let _ = query_msaa_control(h.parent_hwnd, h.list_hwnd, h.pid, &sel_list, &limits);
                let mut list_us = Vec::new();
                let mut btn_us = Vec::new();
                for _ in 0..31 {
                    let t0 = Instant::now();
                    let r = query_msaa_control(h.parent_hwnd, h.list_hwnd, h.pid, &sel_list, &limits);
                    assert!(matches!(r.outcome, MsaaOutcome::Unique(_)));
                    list_us.push(t0.elapsed().as_secs_f64() * 1000.0);

                    let t1 = Instant::now();
                    let rb = query_msaa_control(h.parent_hwnd, h.button_hwnd, h.pid, &sel_btn, &limits);
                    assert!(matches!(rb.outcome, MsaaOutcome::Unique(_)));
                    btn_us.push(t1.elapsed().as_secs_f64() * 1000.0);
                }
                list_us.sort_by(|a, b| a.partial_cmp(b).unwrap());
                btn_us.sort_by(|a, b| a.partial_cmp(b).unwrap());
                let p50 = |v: &[f64]| v[v.len() / 2];
                let p95 = |v: &[f64]| v[((v.len() as f64 * 0.95).ceil() as usize - 1).min(v.len() - 1)];
                println!(
                    "STEP54A_MSAA_NATIVE_BENCH N=31 listbox_p50={:.3}ms listbox_p95={:.3}ms button_p50={:.3}ms button_p95={:.3}ms",
                    p50(&list_us),
                    p95(&list_us),
                    p50(&btn_us),
                    p95(&btn_us),
                );
            });
        }
    }
}
