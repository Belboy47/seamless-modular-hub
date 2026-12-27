//! Shared Windows UI Automation TogglePattern and SelectionItemPattern COM helpers.
//!
//! Single source of truth for pattern IDs, IIDs, vtable slot calls, and state enums so
//! `windows-gui-read` and `windows-gui-input` do not duplicate unsafe COM FFI.
//! Definitions verified against Windows SDK `UIAutomationClient.h` (10.0.26100.0).

#[cfg(windows)]
pub mod snapshots;

// Canonical COM vtable indices verified against Windows SDK 10.0.26100.0 UIAutomationClient.h (0-based):
// IUnknown
pub const VTBL_IUNKNOWN_RELEASE: usize = 2;

// IUIAutomation
pub const VTBL_UIA_ELEMENT_FROM_HANDLE: usize = 6;
pub const VTBL_UIA_CREATE_CACHE_REQUEST: usize = 20;
pub const VTBL_UIA_CREATE_TRUE_CONDITION: usize = 21;

// IUIAutomationCacheRequest
pub const VTBL_CACHE_REQ_ADD_PROPERTY: usize = 3;
pub const VTBL_CACHE_REQ_ADD_PATTERN: usize = 4;
pub const VTBL_CACHE_REQ_PUT_TREE_SCOPE: usize = 7;
pub const VTBL_CACHE_REQ_PUT_AUTOMATION_ELEMENT_MODE: usize = 11;

// AutomationElementMode enum (UIAutomationClient.h)
pub const AUTOMATION_ELEMENT_MODE_NONE: i32 = 0;
pub const AUTOMATION_ELEMENT_MODE_FULL: i32 = 1;

// IUIAutomationElement (current & cached)
pub const VTBL_ELEM_GET_RUNTIME_ID: usize = 4;
pub const VTBL_ELEM_FIND_ALL: usize = 6;
pub const VTBL_ELEM_FIND_ALL_BUILD_CACHE: usize = 8;
pub const VTBL_ELEM_BUILD_UPDATED_CACHE: usize = 9;
pub const VTBL_ELEM_GET_CACHED_PROPERTY_VALUE_EX: usize = 13;
pub const VTBL_ELEM_GET_CURRENT_PATTERN_AS: usize = 14;
pub const VTBL_ELEM_GET_CACHED_PATTERN_AS: usize = 15;
pub const VTBL_ELEM_CURRENT_CONTROL_TYPE: usize = 21;
pub const VTBL_ELEM_CURRENT_NAME: usize = 23;
pub const VTBL_ELEM_CURRENT_HAS_KEYBOARD_FOCUS: usize = 26;
pub const VTBL_ELEM_CURRENT_IS_ENABLED: usize = 28;
pub const VTBL_ELEM_CURRENT_AUTOMATION_ID: usize = 29;
pub const VTBL_ELEM_CURRENT_IS_PASSWORD: usize = 35;
pub const VTBL_ELEM_CURRENT_IS_OFFSCREEN: usize = 38;
pub const VTBL_ELEM_CURRENT_BOUNDING_RECTANGLE: usize = 43;
pub const VTBL_ELEM_CACHED_CONTROL_TYPE: usize = 53;
pub const VTBL_ELEM_CACHED_NAME: usize = 55;
pub const VTBL_ELEM_CACHED_HAS_KEYBOARD_FOCUS: usize = 58;
pub const VTBL_ELEM_CACHED_IS_ENABLED: usize = 60;
pub const VTBL_ELEM_CACHED_AUTOMATION_ID: usize = 61;
pub const VTBL_ELEM_CACHED_IS_PASSWORD: usize = 67;
pub const VTBL_ELEM_CACHED_IS_OFFSCREEN: usize = 70;
pub const VTBL_ELEM_CACHED_BOUNDING_RECTANGLE: usize = 75;

// IUIAutomationElementArray
pub const VTBL_ELEM_ARRAY_LENGTH: usize = 3;
pub const VTBL_ELEM_ARRAY_GET_ELEMENT: usize = 4;

// Pattern vtable slots
pub const VTBL_VALUE_PATTERN_CURRENT_VALUE: usize = 4;
pub const VTBL_TEXT_PATTERN_DOCUMENT_RANGE: usize = 7;
pub const VTBL_TEXT_RANGE_GET_TEXT: usize = 12;
pub const VTBL_TOGGLE_PATTERN_TOGGLE: usize = 3;
pub const VTBL_TOGGLE_PATTERN_CURRENT_TOGGLE_STATE: usize = 4;
pub const VTBL_TOGGLE_PATTERN_CACHED_TOGGLE_STATE: usize = 5;
pub const VTBL_SELECTION_ITEM_PATTERN_SELECT: usize = 3;
pub const VTBL_SELECTION_ITEM_PATTERN_CURRENT_IS_SELECTED: usize = 6;
pub const VTBL_SELECTION_ITEM_PATTERN_CACHED_IS_SELECTED: usize = 8;

// UIA Property IDs (UIAutomationClient.h)
// NOTE: UIA_ValueValuePropertyId (30045) is intentionally NOT exported for cache requests so
// raw password values are never prefetched into a UIA cache.
pub const UIA_RUNTIME_ID_PROPERTY_ID: i32 = 30000;
pub const UIA_BOUNDING_RECTANGLE_PROPERTY_ID: i32 = 30001;
pub const UIA_CONTROL_TYPE_PROPERTY_ID: i32 = 30003;
pub const UIA_NAME_PROPERTY_ID: i32 = 30005;
pub const UIA_HAS_KEYBOARD_FOCUS_PROPERTY_ID: i32 = 30008;
pub const UIA_IS_ENABLED_PROPERTY_ID: i32 = 30010;
pub const UIA_AUTOMATION_ID_PROPERTY_ID: i32 = 30011;
pub const UIA_IS_PASSWORD_PROPERTY_ID: i32 = 30019;
pub const UIA_IS_OFFSCREEN_PROPERTY_ID: i32 = 30022;
pub const UIA_SELECTION_ITEM_IS_SELECTED_PROPERTY_ID: i32 = 30079;
pub const UIA_TOGGLE_TOGGLE_STATE_PROPERTY_ID: i32 = 30086;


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
            std::mem::transmute(vtbl_fn(pat, VTBL_SELECTION_ITEM_PATTERN_SELECT));
        let hr = f(pat);
        if hr < 0 { Err(hr) } else { Ok(()) }
    }

    /// Calls `IUIAutomationElement::GetCachedPatternAs` (vtable slot 15).
    ///
    /// # Safety
    /// `elem` must be a valid `IUIAutomationElement` COM pointer with a populated cache.
    pub unsafe fn query_cached_pattern_on_element(
        elem: *mut c_void,
        pattern_id: i32,
        iid: &ComGuid,
    ) -> (HRESULT, Option<*mut c_void>) {
        if elem.is_null() {
            return (-2147467261, None);
        }
        let mut pat_raw: *mut c_void = ptr::null_mut();
        let f: unsafe extern "system" fn(*mut c_void, i32, *const ComGuid, *mut *mut c_void) -> HRESULT =
            std::mem::transmute(vtbl_fn(elem, VTBL_ELEM_GET_CACHED_PATTERN_AS));
        let hr = f(elem, pattern_id, iid as *const ComGuid, &mut pat_raw);
        if hr >= 0 && !pat_raw.is_null() {
            (hr, Some(pat_raw))
        } else {
            (hr, None)
        }
    }

    /// Calls `IUIAutomationTogglePattern::get_CachedToggleState` (vtable slot 5).
    ///
    /// # Safety
    /// `pat` must be a valid cached `IUIAutomationTogglePattern` COM pointer.
    pub unsafe fn read_cached_toggle_state(pat: *mut c_void) -> Result<ToggleState, HRESULT> {
        let mut raw: i32 = -1;
        let f: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT =
            std::mem::transmute(vtbl_fn(pat, VTBL_TOGGLE_PATTERN_CACHED_TOGGLE_STATE));
        let hr = f(pat, &mut raw);
        if hr < 0 { Err(hr) } else { Ok(ToggleState::from_raw(raw)) }
    }

    /// Calls `IUIAutomationSelectionItemPattern::get_CachedIsSelected` (vtable slot 8).
    ///
    /// # Safety
    /// `pat` must be a valid cached `IUIAutomationSelectionItemPattern` COM pointer.
    pub unsafe fn read_cached_is_selected(pat: *mut c_void) -> Result<bool, HRESULT> {
        let mut raw: BOOL = 0;
        let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT =
            std::mem::transmute(vtbl_fn(pat, VTBL_SELECTION_ITEM_PATTERN_CACHED_IS_SELECTED));
        let hr = f(pat, &mut raw);
        if hr < 0 { Err(hr) } else { Ok(raw != 0) }
    }
}

#[cfg(windows)]
pub use com_impl::{
    invoke_select, invoke_toggle, query_cached_pattern_on_element, query_pattern_on_element,
    read_cached_is_selected, read_cached_toggle_state, read_is_selected, read_toggle_state,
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
        assert_eq!(VTBL_UIA_CREATE_CACHE_REQUEST, 20);
        assert_eq!(VTBL_CACHE_REQ_ADD_PROPERTY, 3);
        assert_eq!(VTBL_CACHE_REQ_ADD_PATTERN, 4);
        assert_eq!(VTBL_CACHE_REQ_PUT_AUTOMATION_ELEMENT_MODE, 11);
        assert_eq!(VTBL_ELEM_FIND_ALL_BUILD_CACHE, 8);
        assert_eq!(VTBL_ELEM_GET_CACHED_PROPERTY_VALUE_EX, 13);
        assert_eq!(VTBL_ELEM_GET_CACHED_PATTERN_AS, 15);
        assert_eq!(VTBL_ELEM_CACHED_CONTROL_TYPE, 53);
        assert_eq!(VTBL_ELEM_CACHED_NAME, 55);
        assert_eq!(VTBL_ELEM_CACHED_HAS_KEYBOARD_FOCUS, 58);
        assert_eq!(VTBL_ELEM_CACHED_IS_ENABLED, 60);
        assert_eq!(VTBL_ELEM_CACHED_AUTOMATION_ID, 61);
        assert_eq!(VTBL_ELEM_CACHED_IS_PASSWORD, 67);
        assert_eq!(VTBL_ELEM_CACHED_IS_OFFSCREEN, 70);
        assert_eq!(VTBL_ELEM_CACHED_BOUNDING_RECTANGLE, 75);
        assert_eq!(VTBL_TEXT_PATTERN_DOCUMENT_RANGE, 7);
        assert_eq!(VTBL_TEXT_RANGE_GET_TEXT, 12);
        assert_eq!(UIA_RUNTIME_ID_PROPERTY_ID, 30000);
        assert_eq!(UIA_IS_PASSWORD_PROPERTY_ID, 30019);
        assert_eq!(UIA_IS_OFFSCREEN_PROPERTY_ID, 30022);
        #[cfg(all(windows, target_pointer_width = "64"))]
        assert_eq!(std::mem::size_of::<snapshots::VariantRaw>(), 24);
    }
}
