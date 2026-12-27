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
pub const VTBL_EXPAND_COLLAPSE_EXPAND: usize = 3;
pub const VTBL_EXPAND_COLLAPSE_COLLAPSE: usize = 4;
pub const VTBL_EXPAND_COLLAPSE_CURRENT_STATE: usize = 5;
pub const VTBL_EXPAND_COLLAPSE_CACHED_STATE: usize = 6;
pub const VTBL_SCROLL_SCROLL: usize = 3;
pub const VTBL_SCROLL_CURRENT_H_PERCENT: usize = 5;
pub const VTBL_SCROLL_CURRENT_V_PERCENT: usize = 6;
pub const VTBL_SCROLL_CURRENT_H_VIEW_SIZE: usize = 7;
pub const VTBL_SCROLL_CURRENT_V_VIEW_SIZE: usize = 8;
pub const VTBL_SCROLL_CURRENT_H_SCROLLABLE: usize = 9;
pub const VTBL_SCROLL_CURRENT_V_SCROLLABLE: usize = 10;
pub const VTBL_SCROLL_ITEM_SCROLL_INTO_VIEW: usize = 3;
pub const VTBL_RANGE_VALUE_SET_VALUE: usize = 3;
pub const VTBL_RANGE_VALUE_CURRENT_VALUE: usize = 4;
pub const VTBL_RANGE_VALUE_CURRENT_IS_READ_ONLY: usize = 5;
pub const VTBL_RANGE_VALUE_CURRENT_MAXIMUM: usize = 6;
pub const VTBL_RANGE_VALUE_CURRENT_MINIMUM: usize = 7;
pub const VTBL_RANGE_VALUE_CURRENT_LARGE_CHANGE: usize = 8;
pub const VTBL_RANGE_VALUE_CURRENT_SMALL_CHANGE: usize = 9;
pub const VTBL_ITEM_CONTAINER_FIND_ITEM_BY_PROPERTY: usize = 3;
pub const VTBL_VIRTUALIZED_ITEM_REALIZE: usize = 3;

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

pub const UIA_RANGE_VALUE_PATTERN_ID: i32 = 10003;
pub const UIA_SCROLL_PATTERN_ID: i32 = 10004;
pub const UIA_EXPAND_COLLAPSE_PATTERN_ID: i32 = 10005;
pub const UIA_SELECTION_ITEM_PATTERN_ID: i32 = 10010;
pub const UIA_TOGGLE_PATTERN_ID: i32 = 10015;
pub const UIA_SCROLL_ITEM_PATTERN_ID: i32 = 10017;
pub const UIA_ITEM_CONTAINER_PATTERN_ID: i32 = 10019;
pub const UIA_VIRTUALIZED_ITEM_PATTERN_ID: i32 = 10020;
/// Windows SDK UIAutomationCore.h: `UIA_E_ELEMENTNOTAVAILABLE` (0x80040201).
pub const UIA_E_ELEMENTNOTAVAILABLE: i32 = 0x80040201_u32 as i32;

/// Fail-closed password probe policy for unrealized virtualized placeholders:
/// WPF `ItemAutomationPeer` returns `UIA_E_ELEMENTNOTAVAILABLE` for `IsPassword` while unrealized
/// (even though `Name`/`ControlType` and `VirtualizedItemPattern` are available).
/// Only `UIA_E_ELEMENTNOTAVAILABLE` on an element confirmed to support `VirtualizedItemPattern`
/// may proceed; any explicit `is_password != 0` or any other failing HRESULT fails closed.
pub fn is_virtualized_placeholder_pw_redacted(
    hr_pw: i32,
    is_pw: i32,
    supports_virtualized_item_pattern: bool,
) -> bool {
    if hr_pw >= 0 {
        return is_pw != 0;
    }
    !(hr_pw == UIA_E_ELEMENTNOTAVAILABLE && supports_virtualized_item_pattern)
}
pub const UIA_SCROLL_PATTERN_NO_SCROLL: f64 = -1.0;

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

pub const IID_IUI_AUTOMATION_SELECTION_ITEM_PATTERN: ComGuid = ComGuid {
    data1: 0xa8efa66a, data2: 0x0fda, data3: 0x421a,
    data4: [0x91, 0x94, 0x38, 0x02, 0x1f, 0x35, 0x78, 0xea],
};
pub const IID_IUI_AUTOMATION_EXPAND_COLLAPSE_PATTERN: ComGuid = ComGuid {
    data1: 0x619be086, data2: 0x1f4e, data3: 0x4ee4,
    data4: [0xba, 0xfa, 0x21, 0x01, 0x28, 0x73, 0x87, 0x30],
};
pub const IID_IUI_AUTOMATION_SCROLL_PATTERN: ComGuid = ComGuid {
    data1: 0x88f4d42a, data2: 0xe881, data3: 0x459d,
    data4: [0xa7, 0x7c, 0x73, 0xbb, 0xbb, 0x7e, 0x02, 0xdc],
};
pub const IID_IUI_AUTOMATION_SCROLL_ITEM_PATTERN: ComGuid = ComGuid {
    data1: 0xb488300f, data2: 0xd015, data3: 0x4f19,
    data4: [0x9c, 0x29, 0xbb, 0x59, 0x5e, 0x36, 0x45, 0xef],
};
pub const IID_IUI_AUTOMATION_RANGE_VALUE_PATTERN: ComGuid = ComGuid {
    data1: 0x59213f4f, data2: 0x7346, data3: 0x49e5,
    data4: [0xb1, 0x20, 0x80, 0x55, 0x59, 0x87, 0xa1, 0x48],
};
/// `IID_IUIAutomationItemContainerPattern` = `c690fdb2-27a8-423c-812d-429773c9084e`.
pub const IID_IUI_AUTOMATION_ITEM_CONTAINER_PATTERN: ComGuid = ComGuid {
    data1: 0xc690fdb2, data2: 0x27a8, data3: 0x423c,
    data4: [0x81, 0x2d, 0x42, 0x97, 0x73, 0xc9, 0x08, 0x4e],
};
/// `IID_IUIAutomationVirtualizedItemPattern` = `6ba3d7a6-04cf-4f11-8793-a8d1cde9969f`.
pub const IID_IUI_AUTOMATION_VIRTUALIZED_ITEM_PATTERN: ComGuid = ComGuid {
    data1: 0x6ba3d7a6, data2: 0x04cf, data3: 0x4f11,
    data4: [0x87, 0x93, 0xa8, 0xd1, 0xcd, 0xe9, 0x96, 0x9f],
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpandCollapseState { Collapsed, Expanded, PartiallyExpanded, LeafNode, Unknown(i32) }
impl ExpandCollapseState {
    pub fn from_raw(raw: i32) -> Self {
        match raw { 0 => Self::Collapsed, 1 => Self::Expanded, 2 => Self::PartiallyExpanded, 3 => Self::LeafNode, o => Self::Unknown(o) }
    }
    pub fn as_str(&self) -> &'static str {
        match self { Self::Collapsed => "collapsed", Self::Expanded => "expanded", Self::PartiallyExpanded => "partially_expanded", Self::LeafNode => "leaf_node", Self::Unknown(_) => "unknown" }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScrollAmount { LargeDecrement = 0, SmallDecrement = 1, NoAmount = 2, LargeIncrement = 3, SmallIncrement = 4 }
impl ScrollAmount {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "large_decrement" | "page_up" | "page_left" => Ok(Self::LargeDecrement),
            "small_decrement" | "line_up" | "line_left" | "up" | "left" => Ok(Self::SmallDecrement),
            "no_amount" | "none" => Ok(Self::NoAmount),
            "large_increment" | "page_down" | "page_right" => Ok(Self::LargeIncrement),
            "small_increment" | "line_down" | "line_right" | "down" | "right" => Ok(Self::SmallIncrement),
            other => Err(format!("unsupported scroll amount '{other}' (expected large_decrement, small_decrement, no_amount, large_increment, small_increment)")),
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self { Self::LargeDecrement => "large_decrement", Self::SmallDecrement => "small_decrement", Self::NoAmount => "no_amount", Self::LargeIncrement => "large_increment", Self::SmallIncrement => "small_increment" }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ScrollPatternSnapshot {
    pub horizontally_scrollable: bool,
    pub vertically_scrollable: bool,
    pub horizontal_scroll_percent: Option<f64>,
    pub vertical_scroll_percent: Option<f64>,
    pub horizontal_view_size: Option<f64>,
    pub vertical_view_size: Option<f64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RangeValuePatternSnapshot {
    pub value: f64, pub minimum: f64, pub maximum: f64,
    pub small_change: f64, pub large_change: f64, pub is_read_only: bool,
}

pub fn validate_range_value_set(target: f64, state: &RangeValuePatternSnapshot) -> Result<(), String> {
    if !target.is_finite() { return Err("range value must be a finite number".to_string()); }
    if state.is_read_only { return Err("target control RangeValuePattern is read-only".to_string()); }
    if !state.minimum.is_finite() || !state.maximum.is_finite() || state.minimum > state.maximum {
        return Err("target control reported invalid RangeValuePattern min/max bounds".to_string());
    }
    if target < state.minimum || target > state.maximum {
        return Err(format!("value {target} is outside control RangeValuePattern bounds [{}, {}]", state.minimum, state.maximum));
    }
    Ok(())
}

pub fn is_expand_collapse_role(role: &str) -> bool {
    matches!(role, "ComboBox" | "TreeItem" | "MenuItem" | "SplitButton" | "DataItem")
}

pub fn is_range_value_role(role: &str) -> bool {
    matches!(role, "Slider" | "Spinner" | "ProgressBar" | "ScrollBar")
}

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

    /// Calls `IUIAutomationExpandCollapsePattern::get_CurrentExpandCollapseState` (vtable slot 5).
    ///
    /// # Safety
    /// `pat` must be a valid `IUIAutomationExpandCollapsePattern` COM pointer.
    pub unsafe fn read_expand_collapse_state(
        pat: *mut c_void,
    ) -> Result<ExpandCollapseState, HRESULT> {
        let mut raw: i32 = -1;
        let f: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT =
            std::mem::transmute(vtbl_fn(pat, VTBL_EXPAND_COLLAPSE_CURRENT_STATE));
        let hr = f(pat, &mut raw);
        if hr < 0 {
            Err(hr)
        } else {
            Ok(ExpandCollapseState::from_raw(raw))
        }
    }

    /// Calls `IUIAutomationExpandCollapsePattern::get_CachedExpandCollapseState` (vtable slot 6).
    ///
    /// # Safety
    /// `pat` must be a valid cached `IUIAutomationExpandCollapsePattern` COM pointer.
    pub unsafe fn read_cached_expand_collapse_state(
        pat: *mut c_void,
    ) -> Result<ExpandCollapseState, HRESULT> {
        let mut raw: i32 = -1;
        let f: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT =
            std::mem::transmute(vtbl_fn(pat, VTBL_EXPAND_COLLAPSE_CACHED_STATE));
        let hr = f(pat, &mut raw);
        if hr < 0 {
            Err(hr)
        } else {
            Ok(ExpandCollapseState::from_raw(raw))
        }
    }

    /// Calls `IUIAutomationExpandCollapsePattern::Expand` (vtable slot 3) exactly once.
    ///
    /// # Safety
    /// `pat` must be a valid `IUIAutomationExpandCollapsePattern` COM pointer.
    pub unsafe fn invoke_expand(pat: *mut c_void) -> Result<(), HRESULT> {
        let f: unsafe extern "system" fn(*mut c_void) -> HRESULT =
            std::mem::transmute(vtbl_fn(pat, VTBL_EXPAND_COLLAPSE_EXPAND));
        let hr = f(pat);
        if hr < 0 { Err(hr) } else { Ok(()) }
    }

    /// Calls `IUIAutomationExpandCollapsePattern::Collapse` (vtable slot 4) exactly once.
    ///
    /// # Safety
    /// `pat` must be a valid `IUIAutomationExpandCollapsePattern` COM pointer.
    pub unsafe fn invoke_collapse(pat: *mut c_void) -> Result<(), HRESULT> {
        let f: unsafe extern "system" fn(*mut c_void) -> HRESULT =
            std::mem::transmute(vtbl_fn(pat, VTBL_EXPAND_COLLAPSE_COLLAPSE));
        let hr = f(pat);
        if hr < 0 { Err(hr) } else { Ok(()) }
    }

    /// Reads current scroll geometry and scrollability from `IUIAutomationScrollPattern` (slots 5..=10).
    ///
    /// # Safety
    /// `pat` must be a valid `IUIAutomationScrollPattern` COM pointer.
    pub unsafe fn read_scroll_state(
        pat: *mut c_void,
    ) -> Result<ScrollPatternSnapshot, HRESULT> {
        let mut h_pct: f64 = UIA_SCROLL_PATTERN_NO_SCROLL;
        let mut v_pct: f64 = UIA_SCROLL_PATTERN_NO_SCROLL;
        let mut h_view: f64 = 0.0;
        let mut v_view: f64 = 0.0;
        let mut h_scroll: BOOL = 0;
        let mut v_scroll: BOOL = 0;

        let f_f64 = |slot: usize, out: &mut f64| -> Result<(), HRESULT> {
            let f: unsafe extern "system" fn(*mut c_void, *mut f64) -> HRESULT =
                std::mem::transmute(vtbl_fn(pat, slot));
            let hr = f(pat, out as *mut f64);
            if hr < 0 { Err(hr) } else { Ok(()) }
        };
        let f_bool = |slot: usize, out: &mut BOOL| -> Result<(), HRESULT> {
            let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT =
                std::mem::transmute(vtbl_fn(pat, slot));
            let hr = f(pat, out as *mut BOOL);
            if hr < 0 { Err(hr) } else { Ok(()) }
        };

        f_f64(VTBL_SCROLL_CURRENT_H_PERCENT, &mut h_pct)?;
        f_f64(VTBL_SCROLL_CURRENT_V_PERCENT, &mut v_pct)?;
        f_f64(VTBL_SCROLL_CURRENT_H_VIEW_SIZE, &mut h_view)?;
        f_f64(VTBL_SCROLL_CURRENT_V_VIEW_SIZE, &mut v_view)?;
        f_bool(VTBL_SCROLL_CURRENT_H_SCROLLABLE, &mut h_scroll)?;
        f_bool(VTBL_SCROLL_CURRENT_V_SCROLLABLE, &mut v_scroll)?;

        Ok(ScrollPatternSnapshot {
            horizontal_scroll_percent: if h_pct.is_finite() && h_pct >= 0.0 {
                Some(h_pct)
            } else {
                None
            },
            vertical_scroll_percent: if v_pct.is_finite() && v_pct >= 0.0 {
                Some(v_pct)
            } else {
                None
            },
            horizontal_view_size: if h_view.is_finite() && h_view >= 0.0 {
                Some(h_view)
            } else {
                None
            },
            vertical_view_size: if v_view.is_finite() && v_view >= 0.0 {
                Some(v_view)
            } else {
                None
            },
            horizontally_scrollable: h_scroll != 0,
            vertically_scrollable: v_scroll != 0,
        })
    }

    /// Calls `IUIAutomationScrollPattern::Scroll` (vtable slot 3) exactly once.
    ///
    /// # Safety
    /// `pat` must be a valid `IUIAutomationScrollPattern` COM pointer.
    pub unsafe fn invoke_scroll(
        pat: *mut c_void,
        horizontal: ScrollAmount,
        vertical: ScrollAmount,
    ) -> Result<(), HRESULT> {
        let f: unsafe extern "system" fn(*mut c_void, i32, i32) -> HRESULT =
            std::mem::transmute(vtbl_fn(pat, VTBL_SCROLL_SCROLL));
        let hr = f(pat, horizontal as i32, vertical as i32);
        if hr < 0 { Err(hr) } else { Ok(()) }
    }

    /// Calls `IUIAutomationScrollItemPattern::ScrollIntoView` (vtable slot 3) exactly once.
    ///
    /// # Safety
    /// `pat` must be a valid `IUIAutomationScrollItemPattern` COM pointer.
    pub unsafe fn invoke_scroll_into_view(pat: *mut c_void) -> Result<(), HRESULT> {
        let f: unsafe extern "system" fn(*mut c_void) -> HRESULT =
            std::mem::transmute(vtbl_fn(pat, VTBL_SCROLL_ITEM_SCROLL_INTO_VIEW));
        let hr = f(pat);
        if hr < 0 { Err(hr) } else { Ok(()) }
    }

    /// Reads current range value properties from `IUIAutomationRangeValuePattern` (slots 4..=9).
    ///
    /// # Safety
    /// `pat` must be a valid `IUIAutomationRangeValuePattern` COM pointer.
    pub unsafe fn read_range_value_state(
        pat: *mut c_void,
    ) -> Result<RangeValuePatternSnapshot, HRESULT> {
        let mut value: f64 = 0.0;
        let mut is_ro: BOOL = 0;
        let mut maximum: f64 = 0.0;
        let mut minimum: f64 = 0.0;
        let mut large_change: f64 = 0.0;
        let mut small_change: f64 = 0.0;

        let f_f64 = |slot: usize, out: &mut f64| -> Result<(), HRESULT> {
            let f: unsafe extern "system" fn(*mut c_void, *mut f64) -> HRESULT =
                std::mem::transmute(vtbl_fn(pat, slot));
            let hr = f(pat, out as *mut f64);
            if hr < 0 { Err(hr) } else { Ok(()) }
        };

        f_f64(VTBL_RANGE_VALUE_CURRENT_VALUE, &mut value)?;
        {
            let f: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT =
                std::mem::transmute(vtbl_fn(pat, VTBL_RANGE_VALUE_CURRENT_IS_READ_ONLY));
            let hr = f(pat, &mut is_ro);
            if hr < 0 {
                return Err(hr);
            }
        }
        f_f64(VTBL_RANGE_VALUE_CURRENT_MAXIMUM, &mut maximum)?;
        f_f64(VTBL_RANGE_VALUE_CURRENT_MINIMUM, &mut minimum)?;
        f_f64(VTBL_RANGE_VALUE_CURRENT_LARGE_CHANGE, &mut large_change)?;
        f_f64(VTBL_RANGE_VALUE_CURRENT_SMALL_CHANGE, &mut small_change)?;

        Ok(RangeValuePatternSnapshot {
            value,
            minimum,
            maximum,
            small_change,
            large_change,
            is_read_only: is_ro != 0,
        })
    }

    /// Calls `IUIAutomationRangeValuePattern::SetValue` (vtable slot 3) exactly once.
    ///
    /// # Safety
    /// `pat` must be a valid `IUIAutomationRangeValuePattern` COM pointer.
    pub unsafe fn invoke_set_range_value(pat: *mut c_void, value: f64) -> Result<(), HRESULT> {
        let f: unsafe extern "system" fn(*mut c_void, f64) -> HRESULT =
            std::mem::transmute(vtbl_fn(pat, VTBL_RANGE_VALUE_SET_VALUE));
        let hr = f(pat, value);
        if hr < 0 { Err(hr) } else { Ok(()) }
    }

    #[link(name = "oleaut32")]
    extern "system" {
        fn SysAllocStringLen(str_in: *const u16, ui: u32) -> *mut u16;
        fn SysFreeString(bstr: *mut u16);
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct VariantBstrArg {
        vt: u16,
        reserved1: u16,
        reserved2: u16,
        reserved3: u16,
        data: [usize; 2],
    }

    /// Calls `IUIAutomationItemContainerPattern::FindItemByProperty` (vtable slot 3) with a `VT_BSTR` value.
    /// Read-only lookup; does NOT call `Realize()`. Caller owns the returned `IUIAutomationElement*` if `Some`.
    ///
    /// # Safety
    /// `pat` must be a valid `IUIAutomationItemContainerPattern` COM pointer and `start_after` must be
    /// null or a valid `IUIAutomationElement` COM pointer.
    pub unsafe fn find_item_by_string_property(
        pat: *mut c_void,
        start_after: *mut c_void,
        property_id: i32,
        value: &str,
    ) -> Result<Option<*mut c_void>, HRESULT> {
        const VT_BSTR: u16 = 8;
        let utf16: Vec<u16> = value.encode_utf16().collect();
        let bstr = SysAllocStringLen(utf16.as_ptr(), utf16.len() as u32);
        if bstr.is_null() {
            return Err(-2147024882_i32); // E_OUTOFMEMORY
        }
        let arg = VariantBstrArg {
            vt: VT_BSTR,
            reserved1: 0,
            reserved2: 0,
            reserved3: 0,
            data: [bstr as usize, 0],
        };
        let mut found: *mut c_void = std::ptr::null_mut();
        let f: unsafe extern "system" fn(
            *mut c_void,
            *mut c_void,
            i32,
            VariantBstrArg,
            *mut *mut c_void,
        ) -> HRESULT = std::mem::transmute(vtbl_fn(pat, VTBL_ITEM_CONTAINER_FIND_ITEM_BY_PROPERTY));
        let hr = f(pat, start_after, property_id, arg, &mut found);
        SysFreeString(bstr);
        if hr < 0 {
            if !found.is_null() {
                release_com_ptr(found);
            }
            Err(hr)
        } else if found.is_null() {
            Ok(None)
        } else {
            Ok(Some(found))
        }
    }

    /// Calls `IUIAutomationVirtualizedItemPattern::Realize` (vtable slot 3) exactly once.
    ///
    /// # Safety
    /// `pat` must be a valid `IUIAutomationVirtualizedItemPattern` COM pointer.
    pub unsafe fn invoke_realize_virtualized_item(pat: *mut c_void) -> Result<(), HRESULT> {
        let f: unsafe extern "system" fn(*mut c_void) -> HRESULT =
            std::mem::transmute(vtbl_fn(pat, VTBL_VIRTUALIZED_ITEM_REALIZE));
        let hr = f(pat);
        if hr < 0 { Err(hr) } else { Ok(()) }
    }
}

#[cfg(windows)]
pub use com_impl::{
    find_item_by_string_property, invoke_collapse, invoke_expand, invoke_realize_virtualized_item,
    invoke_scroll, invoke_scroll_into_view, invoke_select,
    invoke_set_range_value, invoke_toggle, query_cached_pattern_on_element,
    query_pattern_on_element, read_cached_expand_collapse_state, read_cached_is_selected,
    read_cached_toggle_state, read_expand_collapse_state, read_is_selected,
    read_range_value_state, read_scroll_state, read_toggle_state, release_com_ptr,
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

    #[test]
    fn step50b_pattern_constants_enums_and_range_validation() {
        assert_eq!(UIA_RANGE_VALUE_PATTERN_ID, 10003);
        assert_eq!(UIA_SCROLL_PATTERN_ID, 10004);
        assert_eq!(UIA_EXPAND_COLLAPSE_PATTERN_ID, 10005);
        assert_eq!(UIA_SCROLL_ITEM_PATTERN_ID, 10017);
        assert_eq!(VTBL_EXPAND_COLLAPSE_EXPAND, 3);
        assert_eq!(VTBL_EXPAND_COLLAPSE_COLLAPSE, 4);
        assert_eq!(VTBL_EXPAND_COLLAPSE_CURRENT_STATE, 5);
        assert_eq!(VTBL_EXPAND_COLLAPSE_CACHED_STATE, 6);
        assert_eq!(VTBL_SCROLL_SCROLL, 3);
        assert_eq!(VTBL_SCROLL_CURRENT_H_PERCENT, 5);
        assert_eq!(VTBL_SCROLL_CURRENT_V_PERCENT, 6);
        assert_eq!(VTBL_SCROLL_CURRENT_H_VIEW_SIZE, 7);
        assert_eq!(VTBL_SCROLL_CURRENT_V_VIEW_SIZE, 8);
        assert_eq!(VTBL_SCROLL_CURRENT_H_SCROLLABLE, 9);
        assert_eq!(VTBL_SCROLL_CURRENT_V_SCROLLABLE, 10);
        assert_eq!(VTBL_SCROLL_ITEM_SCROLL_INTO_VIEW, 3);
        assert_eq!(VTBL_RANGE_VALUE_SET_VALUE, 3);
        assert_eq!(VTBL_RANGE_VALUE_CURRENT_VALUE, 4);
        assert_eq!(VTBL_RANGE_VALUE_CURRENT_IS_READ_ONLY, 5);
        assert_eq!(VTBL_RANGE_VALUE_CURRENT_MAXIMUM, 6);
        assert_eq!(VTBL_RANGE_VALUE_CURRENT_MINIMUM, 7);
        assert_eq!(VTBL_RANGE_VALUE_CURRENT_LARGE_CHANGE, 8);
        assert_eq!(VTBL_RANGE_VALUE_CURRENT_SMALL_CHANGE, 9);

        assert_eq!(ExpandCollapseState::from_raw(0), ExpandCollapseState::Collapsed);
        assert_eq!(ExpandCollapseState::from_raw(1), ExpandCollapseState::Expanded);
        assert_eq!(ExpandCollapseState::from_raw(2), ExpandCollapseState::PartiallyExpanded);
        assert_eq!(ExpandCollapseState::from_raw(3), ExpandCollapseState::LeafNode);
        assert_eq!(ExpandCollapseState::from_raw(42).as_str(), "unknown");

        assert_eq!(ScrollAmount::parse("large_decrement").unwrap(), ScrollAmount::LargeDecrement);
        assert_eq!(ScrollAmount::parse("small_decrement").unwrap(), ScrollAmount::SmallDecrement);
        assert_eq!(ScrollAmount::parse("no_amount").unwrap(), ScrollAmount::NoAmount);
        assert_eq!(ScrollAmount::parse("large_increment").unwrap(), ScrollAmount::LargeIncrement);
        assert_eq!(ScrollAmount::parse("small_increment").unwrap(), ScrollAmount::SmallIncrement);
        assert!(ScrollAmount::parse("invalid").is_err());
        assert_eq!(ScrollAmount::LargeIncrement as i32, 3);

        assert!(is_expand_collapse_role("ComboBox"));
        assert!(is_expand_collapse_role("TreeItem"));
        assert!(!is_expand_collapse_role("Text"));
        assert!(is_range_value_role("Slider"));
        assert!(is_range_value_role("Spinner"));
        assert!(!is_range_value_role("Button"));

        let snap = RangeValuePatternSnapshot {
            value: 50.0,
            minimum: 0.0,
            maximum: 100.0,
            small_change: 1.0,
            large_change: 10.0,
            is_read_only: false,
        };
        assert!(validate_range_value_set(0.0, &snap).is_ok());
        assert!(validate_range_value_set(100.0, &snap).is_ok());
        assert!(validate_range_value_set(50.5, &snap).is_ok());
        assert!(validate_range_value_set(f64::NAN, &snap).unwrap_err().contains("finite"));
        assert!(validate_range_value_set(f64::INFINITY, &snap).unwrap_err().contains("finite"));
        assert!(validate_range_value_set(-0.1, &snap).unwrap_err().contains("outside"));
        assert!(validate_range_value_set(100.1, &snap).unwrap_err().contains("outside"));

        let ro_snap = RangeValuePatternSnapshot { is_read_only: true, ..snap };
        assert!(validate_range_value_set(50.0, &ro_snap).unwrap_err().contains("read-only"));
    }

    #[test]
    fn step60a_virtualized_pattern_constants_match_windows_sdk() {
        assert_eq!(UIA_ITEM_CONTAINER_PATTERN_ID, 10019);
        assert_eq!(UIA_VIRTUALIZED_ITEM_PATTERN_ID, 10020);
        assert_eq!(VTBL_ITEM_CONTAINER_FIND_ITEM_BY_PROPERTY, 3);
        assert_eq!(VTBL_VIRTUALIZED_ITEM_REALIZE, 3);
        assert!(!is_virtualized_placeholder_pw_redacted(0, 0, false));
        assert!(is_virtualized_placeholder_pw_redacted(0, 1, true));
        assert!(!is_virtualized_placeholder_pw_redacted(UIA_E_ELEMENTNOTAVAILABLE, 1, true));
        assert!(is_virtualized_placeholder_pw_redacted(UIA_E_ELEMENTNOTAVAILABLE, 0, false));
        assert!(is_virtualized_placeholder_pw_redacted(0x80070005_u32 as i32, 0, true));
        assert_eq!(IID_IUI_AUTOMATION_ITEM_CONTAINER_PATTERN.data1, 0xc690fdb2);
        assert_eq!(IID_IUI_AUTOMATION_VIRTUALIZED_ITEM_PATTERN.data1, 0x6ba3d7a6);
    }
}
