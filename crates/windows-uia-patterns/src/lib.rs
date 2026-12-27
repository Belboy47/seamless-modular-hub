//! Shared Windows UI Automation TogglePattern and SelectionItemPattern COM helpers.
//!
//! Single source of truth for pattern IDs, IIDs, vtable slot calls, and state enums so
//! `windows-gui-read` and `windows-gui-input` do not duplicate unsafe COM FFI.
//! Definitions verified against Windows SDK `UIAutomationClient.h` (10.0.26100.0).

#[cfg(windows)]
pub mod snapshots;

// Canonical IUIAutomationElement vtable indices (UIAutomationClient.h, 0-based):
// 0=QueryInterface, 1=AddRef, 2=Release, 3=SetFocus, 4=GetRuntimeId, 5=FindFirst, 6=FindAll, ...
pub const VTBL_ELEM_GET_RUNTIME_ID: usize = 4;
pub const VTBL_ELEM_CURRENT_CONTROL_TYPE: usize = 21;
pub const VTBL_ELEM_CURRENT_NAME: usize = 23;
pub const VTBL_ELEM_CURRENT_IS_ENABLED: usize = 28;
pub const VTBL_ELEM_CURRENT_AUTOMATION_ID: usize = 29;
pub const VTBL_ELEM_CURRENT_IS_PASSWORD: usize = 35;
pub const VTBL_ELEM_CURRENT_IS_OFFSCREEN: usize = 38;


use std::ffi::c_void;

/// `UIA_SelectionItemPatternId` from `UIAutomationClient.h`.
pub const UIA_SELECTION_ITEM_PATTERN_ID: i32 = 10010;
/// `UIA_TogglePatternId` from `UIAutomationClient.h`.
pub const UIA_TOGGLE_PATTERN_ID: i32 = 10015;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComGuid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

/// `IID_IUIAutomationTogglePattern` = `94cf8058-9b8d-4ab9-8bfd-4cd0a33c8c70`.
pub const IID_IUI_AUTOMATION_TOGGLE_PATTERN: ComGuid = ComGuid {
    data1: 0x94cf8058,
    data2: 0x9b8d,
    data3: 0x4ab9,
    data4: [0x8b, 0xfd, 0x4c, 0xd0, 0xa3, 0x3c, 0x8c, 0x70],
};

/// `IID_IUIAutomationSelectionItemPattern` = `a8efa66a-0fda-421a-9194-38021f3578ea`.
pub const IID_IUI_AUTOMATION_SELECTION_ITEM_PATTERN: ComGuid = ComGuid {
    data1: 0xa8efa66a,
    data2: 0x0fda,
    data3: 0x421a,
    data4: [0x91, 0x94, 0x38, 0x02, 0x1f, 0x35, 0x78, 0xea],
};

/// `ToggleState` enum from `UIAutomationCore.h`:
/// `ToggleState_Off = 0`, `ToggleState_On = 1`, `ToggleState_Indeterminate = 2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToggleState {
    Off,
    On,
    Indeterminate,
    Unknown(i32),
}

impl ToggleState {
    pub fn from_raw(raw: i32) -> Self {
        match raw {
            0 => Self::Off,
            1 => Self::On,
            2 => Self::Indeterminate,
            other => Self::Unknown(other),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::On => "on",
            Self::Indeterminate => "indeterminate",
            Self::Unknown(_) => "unknown",
        }
    }
}

/// Bounded set of standard UIA roles for optional tree-level Toggle/SelectionItem state probing
/// in `inspect_window_text` so non-applicable nodes (Text, Group, Pane, etc.) incur zero COM calls.
pub fn is_stateful_control_role(role: &str) -> bool {
    matches!(
        role,
        "CheckBox"
            | "RadioButton"
            | "ListItem"
            | "TabItem"
            | "TreeItem"
            | "MenuItem"
            | "DataItem"
    )
}

#[cfg(windows)]
mod com_impl {
    use super::*;
    use std::ptr;

    #[allow(clippy::upper_case_acronyms)]
    type HRESULT = i32;
    #[allow(clippy::upper_case_acronyms)]
    type BOOL = i32;

    #[inline]
    unsafe fn vtbl_fn(ptr_obj: *mut c_void, index: usize) -> *const c_void {
        let vtbl = *(ptr_obj as *const *const *const c_void);
        *vtbl.add(index)
    }

    /// Calls `IUnknown::Release` (vtable slot 2) on a non-null COM pointer.
    ///
    /// # Safety
    /// `ptr_obj` must be a valid COM interface pointer owned by the caller.
    pub unsafe fn release_com_ptr(ptr_obj: *mut c_void) {
        if !ptr_obj.is_null() {
            let f: unsafe extern "system" fn(*mut c_void) -> u32 =
                std::mem::transmute(vtbl_fn(ptr_obj, 2));
            let _ = f(ptr_obj);
        }
    }

    /// Calls `IUIAutomationElement::GetCurrentPatternAs` (vtable slot 14).
    /// Returns `(hresult, Some(pattern_ptr))` when supported and non-null, or `(hresult, None)` otherwise.
    /// Caller owns any returned `Some(ptr)` and must release it with `release_com_ptr`.
    ///
    /// # Safety
    /// `elem` must be a valid `IUIAutomationElement` COM pointer on an initialized COM thread.
    pub unsafe fn query_pattern_on_element(
        elem: *mut c_void,
        pattern_id: i32,
        iid: &ComGuid,
    ) -> (HRESULT, Option<*mut c_void>) {
        if elem.is_null() {
            return (-2147467261, None); // E_POINTER
        }
        let mut pat_raw: *mut c_void = ptr::null_mut();
        let f: unsafe extern "system" fn(*mut c_void, i32, *const ComGuid, *mut *mut c_void) -> HRESULT =
            std::mem::transmute(vtbl_fn(elem, 14));
        let hr = f(elem, pattern_id, iid as *const ComGuid, &mut pat_raw);
        if hr >= 0 && !pat_raw.is_null() {
            (hr, Some(pat_raw))
        } else {
            (hr, None)
        }
    }

    /// Calls `IUIAutomationTogglePattern::get_CurrentToggleState` (vtable slot 4).
    ///
    /// # Safety
    /// `pat` must be a valid `IUIAutomationTogglePattern` COM pointer.
    pub unsafe fn read_toggle_state(pat: *mut c_void) -> Result<ToggleState, HRESULT> {
        let mut raw: i32 = -1;
        let f: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT =
            std::mem::transmute(vtbl_fn(pat, 4));
        let hr = f(pat, &mut raw);
        if hr < 0 {
            Err(hr)
        } else {
            Ok(ToggleState::from_raw(raw))
        }
    }

    /// Calls `IUIAutomationTogglePattern::Toggle` (vtable slot 3) exactly once.
    ///
    /// # Safety
    /// `pat` must be a valid `IUIAutomationTogglePattern` COM pointer.
    pub unsafe fn invoke_toggle(pat: *mut c_void) -> Result<(), HRESULT> {
        let f: unsafe extern "system" fn(*mut c_void) -> HRESULT =
            std::mem::transmute(vtbl_fn(pat, 3));
        let hr = f(pat);
        if hr < 0 { Err(hr) } else { Ok(()) }
    }

    /// Calls `IUIAutomationSelectionItemPattern::get_CurrentIsSelected` (vtable slot 6).
    ///
    /// # Safety
    /// `pat` must be a valid `IUIAutomationSelectionItemPattern` COM pointer.
    pub unsafe fn read_is_selected(pat: *mut c_void) -> Result<bool, HRESULT> {
        let mut raw: BOOL = 0;
        let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT =
            std::mem::transmute(vtbl_fn(pat, 6));
        let hr = f(pat, &mut raw);
        if hr < 0 {
            Err(hr)
        } else {
            Ok(raw != 0)
        }
    }

    /// Calls `IUIAutomationSelectionItemPattern::Select` (vtable slot 3) exactly once.
    ///
    /// # Safety
    /// `pat` must be a valid `IUIAutomationSelectionItemPattern` COM pointer.
    pub unsafe fn invoke_select(pat: *mut c_void) -> Result<(), HRESULT> {
        let f: unsafe extern "system" fn(*mut c_void) -> HRESULT =
            std::mem::transmute(vtbl_fn(pat, 3));
        let hr = f(pat);
        if hr < 0 { Err(hr) } else { Ok(()) }
    }
}

#[cfg(windows)]
pub use com_impl::{
    invoke_select, invoke_toggle, query_pattern_on_element, read_is_selected, read_toggle_state,
    release_com_ptr,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toggle_state_and_pattern_constants_match_windows_sdk() {
        assert_eq!(UIA_SELECTION_ITEM_PATTERN_ID, 10010);
        assert_eq!(UIA_TOGGLE_PATTERN_ID, 10015);
        assert_eq!(ToggleState::from_raw(0), ToggleState::Off);
        assert_eq!(ToggleState::from_raw(0).as_str(), "off");
        assert_eq!(ToggleState::from_raw(1), ToggleState::On);
        assert_eq!(ToggleState::from_raw(1).as_str(), "on");
        assert_eq!(ToggleState::from_raw(2), ToggleState::Indeterminate);
        assert_eq!(ToggleState::from_raw(2).as_str(), "indeterminate");
        assert_eq!(ToggleState::from_raw(99), ToggleState::Unknown(99));
        assert_eq!(ToggleState::from_raw(99).as_str(), "unknown");
        assert!(is_stateful_control_role("CheckBox"));
        assert!(is_stateful_control_role("RadioButton"));
        assert!(is_stateful_control_role("ListItem"));
        assert!(is_stateful_control_role("TabItem"));
        assert!(!is_stateful_control_role("Text"));
        assert!(!is_stateful_control_role("Pane"));
    }
}
