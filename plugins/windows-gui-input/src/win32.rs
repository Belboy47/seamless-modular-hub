//! Windows Win32 input backend (target verification, elevation/desktop checks,
//! and explicitly gated SendInput).
//!
//! IMPORTANT LIMITATION: Win32 `SendInput` injects events into the shared desktop
//! input queue rather than an isolated per-window channel. Even though SMH verifies
//! target identity, foreground state, visibility, and non-elevation before each step,
//! a microsecond-scale focus change between verification and kernel dispatch cannot
//! be eliminated at the Win32 API level. Therefore, native `SendInput` execution is
//! **gated off by default** (`SMH_GUI_INPUT_ALLOW_NATIVE=1` required locally).

use crate::backend::{
    compute_wrapping_tick_idle_ms, evaluate_non_interference_preflight, FocusOutcome,
    InputBackend, NonInterferenceDenial, NonInterferencePreflight, SessionActivityStatus,
    UiaPreflightOutcome, VerifiedTarget,
};
use crate::policy::{MouseButton, RectPx, TargetWindowSpec};
use crate::uia::{UiaControlSelector, UiaInvokeObserveOpts, UiaInvokeOutcome, UiaSelectOutcome, UiaSetValueObserveOpts, UiaSetValueOutcome, UiaExpandCollapseOutcome, UiaRealizeItemOutcome, UiaScrollIntoViewOutcome, UiaScrollOutcome, UiaSetRangeValueOutcome, UiaToggleOutcome, UiaValueObservation, UiaWindowObservation};

/// Verifies that `focus_window` actually promoted `target_hwnd` to foreground.
/// Never accepts a nonzero `SetForegroundWindow` return alone when `GetForegroundWindow()` disagrees.
pub fn focus_promotion_succeeded(target_hwnd: u64, fg_after_hwnd: u64) -> bool {
    target_hwnd != 0 && fg_after_hwnd == target_hwnd
}

pub struct RealWindowsInputBackend {
    native_execution_allowed: bool,
}

impl RealWindowsInputBackend {
    pub fn new(native_execution_allowed: bool) -> Self {
        Self {
            native_execution_allowed,
        }
    }
}

#[cfg(not(windows))]
impl InputBackend for RealWindowsInputBackend {
    fn backend_kind(&self) -> &'static str {
        "unsupported_non_windows"
    }

    fn is_mock(&self) -> bool {
        false
    }

    fn is_native_gated(&self) -> bool {
        !self.native_execution_allowed
    }

    fn virtual_desktop_bounds(&self) -> Result<RectPx, String> {
        Err("unsupported platform: windows_gui_input requires Windows".to_string())
    }

    fn session_activity_status(&self) -> SessionActivityStatus {
        SessionActivityStatus {
            foreground_hwnd: 0,
            foreground_pid: None,
            session_idle_ms: None,
            idle_source: "unavailable",
            idle_includes_injected_input: true,
            idle_non_atomic_hint: true,
        }
    }

    fn verify_desktop_session(&self) -> Result<(), String> {
        Err("unsupported platform: windows_gui_input requires Windows".to_string())
    }

    fn verify_desktop_pointer_point(
        &self,
        _expected_abs_x: i32,
        _expected_abs_y: i32,
    ) -> Result<(), String> {
        Err("unsupported platform: windows_gui_input requires Windows".to_string())
    }

    fn verify_desktop_foreground(&self) -> Result<Option<VerifiedTarget>, String> {
        Err("unsupported platform: windows_gui_input requires Windows".to_string())
    }

    fn focus_window(
        &mut self,
        _hwnd: u64,
        _expected_pid: Option<u32>,
        _restore_if_minimized: bool,
    ) -> Result<FocusOutcome, String> {
        Err("unsupported platform: windows_gui_input requires Windows".to_string())
    }

    fn verify_session_and_target(
        &self,
        _target: &TargetWindowSpec,
    ) -> Result<VerifiedTarget, String> {
        Err("unsupported platform: windows_gui_input requires Windows".to_string())
    }

    fn verify_pointer_recipient(
        &self,
        _target: &TargetWindowSpec,
        _expected_abs_x: i32,
        _expected_abs_y: i32,
        _expected_bounds: &RectPx,
    ) -> Result<(), String> {
        Err("unsupported platform: windows_gui_input requires Windows".to_string())
    }

    fn send_mouse_move(&mut self, _abs_x: i32, _abs_y: i32) -> Result<(), String> {
        Err("unsupported platform: windows_gui_input requires Windows".to_string())
    }

    fn send_mouse_button(&mut self, _button: MouseButton, _down: bool) -> Result<(), String> {
        Err("unsupported platform: windows_gui_input requires Windows".to_string())
    }

    fn send_mouse_scroll(&mut self, _delta_x: i32, _delta_y: i32) -> Result<(), String> {
        Err("unsupported platform: windows_gui_input requires Windows".to_string())
    }

    fn send_key(&mut self, _vk: u16, _down: bool) -> Result<(), String> {
        Err("unsupported platform: windows_gui_input requires Windows".to_string())
    }

    fn send_unicode_char_tap(&mut self, _ch: char) -> Result<usize, String> {
        Err("unsupported platform: windows_gui_input requires Windows".to_string())
    }

    fn set_clipboard_text(&mut self, _text: &str) -> Result<(), String> {
        Err("unsupported platform: windows_gui_input requires Windows".to_string())
    }

    fn get_clipboard_text(&self) -> Result<Option<String>, String> {
        Err("unsupported platform: windows_gui_input requires Windows".to_string())
    }

    fn uia_set_value(
        &mut self,
        _target: &TargetWindowSpec,
        _selector: &UiaControlSelector,
        _value: &str,
        _timeout_ms: u64,
        _preflight: &NonInterferencePreflight,
        _pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
    ) -> Result<UiaPreflightOutcome<(VerifiedTarget, bool, UiaSetValueOutcome)>, String> {
        Err("unsupported platform: windows_gui_input requires Windows".to_string())
    }

    fn uia_invoke(
        &mut self,
        _target: &TargetWindowSpec,
        _selector: &UiaControlSelector,
        _timeout_ms: u64,
        _preflight: &NonInterferencePreflight,
        _pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
    ) -> Result<UiaPreflightOutcome<(VerifiedTarget, bool, UiaInvokeOutcome)>, String> {
        Err("unsupported platform: windows_gui_input requires Windows".to_string())
    }

    fn uia_toggle(
        &mut self,
        _target: &TargetWindowSpec,
        _selector: &UiaControlSelector,
        _timeout_ms: u64,
        _preflight: &NonInterferencePreflight,
        _pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
    ) -> Result<UiaPreflightOutcome<(VerifiedTarget, bool, UiaToggleOutcome)>, String> {
        Err("unsupported platform: windows_gui_input requires Windows".to_string())
    }

    fn uia_select(
        &mut self,
        _target: &TargetWindowSpec,
        _selector: &UiaControlSelector,
        _timeout_ms: u64,
        _preflight: &NonInterferencePreflight,
        _pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
    ) -> Result<UiaPreflightOutcome<(VerifiedTarget, bool, UiaSelectOutcome)>, String> {
        Err("unsupported platform: windows_gui_input requires Windows".to_string())
    }
    fn uia_expand_collapse(
        &mut self,
        _target: &TargetWindowSpec,
        _selector: &UiaControlSelector,
        _action: &str,
        _timeout_ms: u64,
        _preflight: &NonInterferencePreflight,
        _pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
    ) -> Result<UiaPreflightOutcome<(VerifiedTarget, bool, UiaExpandCollapseOutcome)>, String> {
        Err("unsupported platform: windows_gui_input requires Windows".to_string())
    }
    fn uia_scroll(
        &mut self,
        _target: &TargetWindowSpec,
        _selector: &UiaControlSelector,
        _horizontal: smh_windows_uia_patterns::ScrollAmount,
        _vertical: smh_windows_uia_patterns::ScrollAmount,
        _timeout_ms: u64,
        _preflight: &NonInterferencePreflight,
        _pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
    ) -> Result<UiaPreflightOutcome<(VerifiedTarget, bool, UiaScrollOutcome)>, String> {
        Err("unsupported platform: windows_gui_input requires Windows".to_string())
    }
    fn uia_scroll_into_view(
        &mut self,
        _target: &TargetWindowSpec,
        _selector: &UiaControlSelector,
        _timeout_ms: u64,
        _preflight: &NonInterferencePreflight,
        _pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
    ) -> Result<UiaPreflightOutcome<(VerifiedTarget, bool, UiaScrollIntoViewOutcome)>, String> {
        Err("unsupported platform: windows_gui_input requires Windows".to_string())
    }
    fn uia_realize_item(
        &mut self,
        _target: &TargetWindowSpec,
        _container_selector: &UiaControlSelector,
        _item_selector: &UiaControlSelector,
        _timeout_ms: u64,
        _preflight: &NonInterferencePreflight,
        _pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
    ) -> Result<UiaPreflightOutcome<(VerifiedTarget, bool, UiaRealizeItemOutcome)>, String> {
        Err("unsupported platform: windows_gui_input requires Windows".to_string())
    }
    fn uia_set_range_value(
        &mut self,
        _target: &TargetWindowSpec,
        _selector: &UiaControlSelector,
        _value: f64,
        _timeout_ms: u64,
        _preflight: &NonInterferencePreflight,
        _pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
    ) -> Result<UiaPreflightOutcome<(VerifiedTarget, bool, UiaSetRangeValueOutcome)>, String> {
        Err("unsupported platform: windows_gui_input requires Windows".to_string())
    }    fn observe_uia_control_value_fresh(
        &self,
        _target: &TargetWindowSpec,
        _selector: &UiaControlSelector,
        expected_value: &str,
        _opts: &UiaSetValueObserveOpts,
    ) -> UiaValueObservation {
        crate::uia::value_observation_error("error", expected_value, 0, "unsupported platform: UIA observation requires Windows".to_string())
    }
    fn observe_uia_window_summary_fresh(
        &self,
        _target: &TargetWindowSpec,
        opts: &UiaInvokeObserveOpts,
    ) -> UiaWindowObservation {
        crate::uia::window_observation_error("error", opts.has_filters(), 0, "unsupported platform: UIA observation requires Windows".to_string())
    }
}

#[cfg(not(windows))]
pub(crate) fn current_clipboard_seq() -> Option<u32> {
    None
}

#[cfg(not(windows))]
pub(crate) fn last_set_clipboard_seq() -> Option<u32> {
    None
}

#[cfg(windows)]
pub(crate) use win_impl::{current_clipboard_seq, last_set_clipboard_seq};

#[cfg(windows)]
#[allow(clippy::upper_case_acronyms, non_camel_case_types)]
mod win_impl {
    use super::*;
    use std::ffi::{c_char, c_void};
    use std::mem::{size_of, zeroed};
    use std::ptr;
    use std::sync::atomic::{AtomicU32, Ordering};

    // Stores the clipboard sequence number captured inside the clipboard lock
    // right after SetClipboardData succeeds (0 means unset or no-access sentinel).
    static LAST_SET_CLIPBOARD_SEQ: AtomicU32 = AtomicU32::new(0);

    pub(crate) fn current_clipboard_seq() -> Option<u32> {
        let seq = unsafe { GetClipboardSequenceNumber() };
        if seq == 0 { None } else { Some(seq) }
    }

    pub(crate) fn last_set_clipboard_seq() -> Option<u32> {
        let seq = LAST_SET_CLIPBOARD_SEQ.load(Ordering::Acquire);
        if seq == 0 { None } else { Some(seq) }
    }

    type BOOL = i32;
    type DWORD = u32;
    type UINT = u32;
    type LONG = i32;
    type WORD = u16;
    type ULONG_PTR = usize;
    type HWND = *mut c_void;
    type HANDLE = *mut c_void;
    type HDESK = *mut c_void;
    type HMODULE = *mut c_void;

    const DESKTOP_READOBJECTS: DWORD = 0x0001;
    const PROCESS_QUERY_LIMITED_INFORMATION: DWORD = 0x1000;
    const TOKEN_QUERY: DWORD = 0x0008;
    const TOKEN_ELEVATION_CLASS: DWORD = 20;

    const INPUT_MOUSE: DWORD = 0;
    const INPUT_KEYBOARD: DWORD = 1;

    const MOUSEEVENTF_MOVE: DWORD = 0x0001;
    const MOUSEEVENTF_LEFTDOWN: DWORD = 0x0002;
    const MOUSEEVENTF_LEFTUP: DWORD = 0x0004;
    const MOUSEEVENTF_RIGHTDOWN: DWORD = 0x0008;
    const MOUSEEVENTF_RIGHTUP: DWORD = 0x0010;
    const MOUSEEVENTF_MIDDLEDOWN: DWORD = 0x0020;
    const MOUSEEVENTF_MIDDLEUP: DWORD = 0x0040;
    const MOUSEEVENTF_WHEEL: DWORD = 0x0800;
    const MOUSEEVENTF_HWHEEL: DWORD = 0x01000;
    const MOUSEEVENTF_VIRTUALDESK: DWORD = 0x4000;
    const MOUSEEVENTF_ABSOLUTE: DWORD = 0x8000;

    const KEYEVENTF_KEYUP: DWORD = 0x0002;
    const KEYEVENTF_UNICODE: DWORD = 0x0004;

    const SM_XVIRTUALSCREEN: i32 = 76;
    const SM_YVIRTUALSCREEN: i32 = 77;
    const SM_CXVIRTUALSCREEN: i32 = 78;
    const SM_CYVIRTUALSCREEN: i32 = 79;
    const GA_ROOT: UINT = 2;
    const SW_RESTORE: i32 = 9;
    const CF_UNICODETEXT: UINT = 13;
    const GMEM_MOVEABLE: UINT = 0x0002;
    const HWND_MESSAGE: HWND = -3isize as HWND;
    const CLIPBOARD_OPEN_RETRIES: usize = 10;
    const CLIPBOARD_OPEN_RETRY_MS: u64 = 10;

    const NATIVE_GATE_MSG: &str = "native Win32 SendInput execution is gated off by default (Win32 SendInput targets the shared desktop input queue and cannot prevent microsecond focus-change races; set SMH_GUI_INPUT_ALLOW_NATIVE=1 locally only for operator-supervised benign-window staging)";

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct POINT {
        x: LONG,
        y: LONG,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct RECT {
        left: LONG,
        top: LONG,
        right: LONG,
        bottom: LONG,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct TOKEN_ELEVATION {
        token_is_elevated: DWORD,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MOUSEINPUT {
        dx: LONG,
        dy: LONG,
        mouse_data: DWORD,
        dw_flags: DWORD,
        time: DWORD,
        dw_extra_info: ULONG_PTR,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct KEYBDINPUT {
        w_vk: WORD,
        w_scan: WORD,
        dw_flags: DWORD,
        time: DWORD,
        dw_extra_info: ULONG_PTR,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct HARDWAREINPUT {
        u_msg: DWORD,
        w_param_l: WORD,
        w_param_h: WORD,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    union INPUT_UNION {
        mi: MOUSEINPUT,
        ki: KEYBDINPUT,
        hi: HARDWAREINPUT,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct LASTINPUTINFO {
        cb_size: UINT,
        dw_time: DWORD,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct INPUT {
        r#type: DWORD,
        u: INPUT_UNION,
    }

    #[link(name = "user32")]
    extern "system" {
        fn OpenInputDesktop(dw_flags: DWORD, f_inherit: BOOL, dw_desired_access: DWORD) -> HDESK;
        fn CloseDesktop(h_desktop: HDESK) -> BOOL;
        fn IsWindow(hwnd: HWND) -> BOOL;
        fn IsWindowVisible(hwnd: HWND) -> BOOL;
        fn IsIconic(hwnd: HWND) -> BOOL;
        fn IsWindowEnabled(hwnd: HWND) -> BOOL;
        fn GetForegroundWindow() -> HWND;
        fn GetLastInputInfo(plii: *mut LASTINPUTINFO) -> BOOL;
        fn ShowWindow(hwnd: HWND, n_cmd_show: i32) -> BOOL;
        fn BringWindowToTop(hwnd: HWND) -> BOOL;
        fn SetForegroundWindow(hwnd: HWND) -> BOOL;
        fn GetWindowRect(hwnd: HWND, lp_rect: *mut RECT) -> BOOL;
        fn GetWindowTextW(hwnd: HWND, lp_string: *mut u16, n_max_count: i32) -> i32;
        fn GetClassNameW(hwnd: HWND, lp_class_name: *mut u16, n_max_count: i32) -> i32;
        fn GetWindowThreadProcessId(hwnd: HWND, lpdw_process_id: *mut DWORD) -> DWORD;
        fn GetCursorPos(lp_point: *mut POINT) -> BOOL;
        fn WindowFromPoint(point: POINT) -> HWND;
        fn GetAncestor(hwnd: HWND, ga_flags: UINT) -> HWND;
        fn GetSystemMetrics(n_index: i32) -> i32;
        fn SendInput(c_inputs: UINT, p_inputs: *const INPUT, cb_size: i32) -> UINT;
        fn OpenClipboard(h_wnd_new_owner: HWND) -> BOOL;
        fn CloseClipboard() -> BOOL;
        fn EmptyClipboard() -> BOOL;
        fn SetClipboardData(u_format: UINT, h_mem: HANDLE) -> HANDLE;
        fn GetClipboardData(u_format: UINT) -> HANDLE;
        fn GetClipboardSequenceNumber() -> DWORD;
        fn IsClipboardFormatAvailable(format: UINT) -> BOOL;
        fn CreateWindowExW(
            dw_ex_style: DWORD,
            lp_class_name: *const u16,
            lp_window_name: *const u16,
            dw_style: DWORD,
            x: i32,
            y: i32,
            n_width: i32,
            n_height: i32,
            h_wnd_parent: HWND,
            h_menu: HANDLE,
            h_instance: HMODULE,
            lp_param: *mut c_void,
        ) -> HWND;
        fn DestroyWindow(hwnd: HWND) -> BOOL;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryA(lp_lib_file_name: *const c_char) -> HMODULE;
        fn GetProcAddress(hmodule: HMODULE, lp_proc_name: *const c_char) -> *const c_void;
        fn OpenProcess(
            dw_desired_access: DWORD,
            b_inherit_handle: BOOL,
            dw_process_id: DWORD,
        ) -> HANDLE;
        fn CloseHandle(h_object: HANDLE) -> BOOL;
        fn GlobalAlloc(u_flags: UINT, dw_bytes: usize) -> HANDLE;
        fn GlobalFree(h_mem: HANDLE) -> HANDLE;
        fn GlobalLock(h_mem: HANDLE) -> *mut c_void;
        fn GlobalUnlock(h_mem: HANDLE) -> BOOL;
        fn GlobalSize(h_mem: HANDLE) -> usize;
        fn GetLastError() -> DWORD;
        fn GetTickCount() -> DWORD;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(
            process_handle: HANDLE,
            desired_access: DWORD,
            token_handle: *mut HANDLE,
        ) -> BOOL;
        fn GetTokenInformation(
            token_handle: HANDLE,
            token_information_class: DWORD,
            token_information: *mut c_void,
            token_information_length: DWORD,
            return_length: *mut DWORD,
        ) -> BOOL;
    }

    fn set_per_monitor_dpi_aware() {
        unsafe {
            let user32 = LoadLibraryA(c"user32.dll".as_ptr());
            if !user32.is_null() {
                let proc = GetProcAddress(user32, c"SetProcessDpiAwarenessContext".as_ptr());
                if !proc.is_null() {
                    type FnSetDpi = unsafe extern "system" fn(isize) -> BOOL;
                    let f: FnSetDpi = std::mem::transmute(proc);
                    let _ = f(-4);
                }
            }
        }
    }

    fn utf16_to_string(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }

    /// Fails closed if the target process is elevated or inaccessible (e.g. UIPI / protected).
    fn ensure_target_not_elevated(pid: DWORD) -> Result<(), String> {
        unsafe {
            let proc_handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if proc_handle.is_null() {
                return Err(format!(
                    "target process pid {pid} is inaccessible or protected (failing closed)"
                ));
            }
            let mut tok: HANDLE = ptr::null_mut();
            let ok_tok = OpenProcessToken(proc_handle, TOKEN_QUERY, &mut tok);
            if ok_tok == 0 || tok.is_null() {
                CloseHandle(proc_handle);
                return Err(format!(
                    "cannot inspect elevation token for target pid {pid} (failing closed)"
                ));
            }
            let mut elev = TOKEN_ELEVATION::default();
            let mut ret_len: DWORD = 0;
            let ok_info = GetTokenInformation(
                tok,
                TOKEN_ELEVATION_CLASS,
                (&mut elev as *mut TOKEN_ELEVATION) as *mut c_void,
                size_of::<TOKEN_ELEVATION>() as DWORD,
                &mut ret_len,
            );
            CloseHandle(tok);
            CloseHandle(proc_handle);
            if ok_info == 0 {
                return Err(format!(
                    "GetTokenInformation(TokenElevation) failed for target pid {pid} (failing closed)"
                ));
            }
            if elev.token_is_elevated != 0 {
                return Err(format!(
                    "target process pid {pid} is elevated (UIPI/elevation bypass is disallowed)"
                ));
            }
            Ok(())
        }
    }

    fn dispatch_inputs_count(inputs: &[INPUT]) -> usize {
        if inputs.is_empty() {
            return 0;
        }
        unsafe {
            SendInput(
                inputs.len() as UINT,
                inputs.as_ptr(),
                size_of::<INPUT>() as i32,
            ) as usize
        }
    }

    fn dispatch_inputs(inputs: &[INPUT]) -> Result<(), String> {
        if inputs.is_empty() {
            return Ok(());
        }
        let sent = dispatch_inputs_count(inputs);
        if sent != inputs.len() {
            return Err("Win32 SendInput failed or was blocked by UIPI/session policy".to_string());
        }
        Ok(())
    }

    fn verify_interactive_desktop() -> Result<(), String> {
        unsafe {
            let desk = OpenInputDesktop(0, 0, DESKTOP_READOBJECTS);
            if desk.is_null() {
                return Err(
                    "interactive desktop is unavailable, locked, or on a secure desktop"
                        .to_string(),
                );
            }
            CloseDesktop(desk);
        }
        Ok(())
    }

    fn read_window_metadata(hwnd: HWND, hwnd_val: u64, pid: DWORD) -> Result<VerifiedTarget, String> {
        unsafe {
            let mut title_buf = [0u16; 256];
            let tlen = GetWindowTextW(hwnd, title_buf.as_mut_ptr(), title_buf.len() as i32);
            let title = if tlen > 0 {
                utf16_to_string(&title_buf[..tlen as usize])
            } else {
                String::new()
            };
            let mut cls_buf = [0u16; 256];
            let clen = GetClassNameW(hwnd, cls_buf.as_mut_ptr(), cls_buf.len() as i32);
            let class_name = if clen > 0 {
                utf16_to_string(&cls_buf[..clen as usize])
            } else {
                String::new()
            };
            let mut rect = RECT::default();
            if GetWindowRect(hwnd, &mut rect) == 0 {
                return Err(format!("GetWindowRect failed for hwnd {hwnd_val}"));
            }
            let w_i32 = rect
                .right
                .checked_sub(rect.left)
                .ok_or_else(|| "target window width overflow".to_string())?;
            let h_i32 = rect
                .bottom
                .checked_sub(rect.top)
                .ok_or_else(|| "target window height overflow".to_string())?;
            Ok(VerifiedTarget {
                hwnd: hwnd_val,
                pid,
                title,
                class_name,
                bounds_px: RectPx {
                    x: rect.left,
                    y: rect.top,
                    width: w_i32.max(0) as u32,
                    height: h_i32.max(0) as u32,
                },
            })
        }
    }

    impl InputBackend for RealWindowsInputBackend {
        fn backend_kind(&self) -> &'static str {
            "windows_win32_sendinput"
        }

        fn is_mock(&self) -> bool {
            false
        }

        fn is_native_gated(&self) -> bool {
            !self.native_execution_allowed
        }

        fn virtual_desktop_bounds(&self) -> Result<RectPx, String> {
            set_per_monitor_dpi_aware();
            unsafe {
                let x = GetSystemMetrics(SM_XVIRTUALSCREEN);
                let y = GetSystemMetrics(SM_YVIRTUALSCREEN);
                let w = GetSystemMetrics(SM_CXVIRTUALSCREEN);
                let h = GetSystemMetrics(SM_CYVIRTUALSCREEN);
                if w <= 0 || h <= 0 {
                    return Err(format!(
                        "virtual desktop has non-positive dimensions ({w}x{h})"
                    ));
                }
                Ok(RectPx {
                    x,
                    y,
                    width: w as u32,
                    height: h as u32,
                })
            }
        }

        fn session_activity_status(&self) -> SessionActivityStatus {
            query_session_activity_status()
        }

        fn verify_desktop_session(&self) -> Result<(), String> {
            set_per_monitor_dpi_aware();
            verify_interactive_desktop()
        }

        fn verify_desktop_pointer_point(
            &self,
            expected_abs_x: i32,
            expected_abs_y: i32,
        ) -> Result<(), String> {
            self.verify_desktop_session()?;
            let bounds = self.virtual_desktop_bounds()?;
            unsafe {
                let mut pt = POINT::default();
                if GetCursorPos(&mut pt) == 0 {
                    return Err(
                        "GetCursorPos failed before pointer dispatch (failing closed)".to_string(),
                    );
                }
                if pt.x.abs_diff(expected_abs_x) > 1 || pt.y.abs_diff(expected_abs_y) > 1 {
                    return Err(format!(
                        "actual cursor position ({}, {}) does not match expected desktop point ({expected_abs_x}, {expected_abs_y})",
                        pt.x, pt.y
                    ));
                }
                crate::policy::resolve_desktop_point(&bounds, "screen_physical", pt.x, pt.y)?;
                let hit = WindowFromPoint(pt);
                if !hit.is_null() {
                    let mut hit_pid: DWORD = 0;
                    GetWindowThreadProcessId(hit, &mut hit_pid);
                    if hit_pid != 0 {
                        ensure_target_not_elevated(hit_pid)?;
                    }
                }
            }
            Ok(())
        }

        fn verify_desktop_foreground(&self) -> Result<Option<VerifiedTarget>, String> {
            self.verify_desktop_session()?;
            unsafe {
                let fg = GetForegroundWindow();
                if fg.is_null() {
                    return Ok(None);
                }
                let mut fg_pid: DWORD = 0;
                GetWindowThreadProcessId(fg, &mut fg_pid);
                if fg_pid != 0 {
                    ensure_target_not_elevated(fg_pid)?;
                }
                let meta = read_window_metadata(fg, fg as usize as u64, fg_pid)?;
                Ok(Some(meta))
            }
        }

        fn focus_window(
            &mut self,
            hwnd_val: u64,
            expected_pid: Option<u32>,
            restore_if_minimized: bool,
        ) -> Result<FocusOutcome, String> {
            if !self.native_execution_allowed {
                return Err(NATIVE_GATE_MSG.to_string());
            }
            set_per_monitor_dpi_aware();
            self.verify_desktop_session()?;
            if hwnd_val == 0 {
                return Err("focus_window requires non-zero hwnd".to_string());
            }
            unsafe {
                let hwnd = hwnd_val as usize as HWND;
                if hwnd.is_null() || IsWindow(hwnd) == 0 {
                    return Err(format!(
                        "unknown or inaccessible target window hwnd: {hwnd_val}"
                    ));
                }
                if IsWindowVisible(hwnd) == 0 {
                    return Err(format!(
                        "target window hwnd {hwnd_val} is hidden and cannot be focused"
                    ));
                }
                if IsWindowEnabled(hwnd) == 0 {
                    return Err(format!(
                        "target window hwnd {hwnd_val} is disabled and cannot be focused"
                    ));
                }
                let mut actual_pid: DWORD = 0;
                GetWindowThreadProcessId(hwnd, &mut actual_pid);
                if actual_pid == 0 {
                    return Err(format!(
                        "unable to resolve process id for window hwnd {hwnd_val}"
                    ));
                }
                if let Some(exp_pid) = expected_pid {
                    if actual_pid != exp_pid {
                        return Err(format!(
                            "target window hwnd {hwnd_val} pid mismatch (expected {exp_pid}, actual {actual_pid})"
                        ));
                    }
                }
                ensure_target_not_elevated(actual_pid)?;
                if IsIconic(hwnd) != 0 {
                    if !restore_if_minimized {
                        return Err(format!(
                            "target window hwnd {hwnd_val} is minimized (set restore_if_minimized=true to restore)"
                        ));
                    }
                    let _ = ShowWindow(hwnd, SW_RESTORE);
                }
                let fg_before = GetForegroundWindow() as usize as u64;
                let _ = BringWindowToTop(hwnd);
                let set_fg_returned = SetForegroundWindow(hwnd) != 0;
                let fg_after = GetForegroundWindow() as usize as u64;
                if !crate::win32::focus_promotion_succeeded(hwnd_val, fg_after) {
                    return Err(format!(
                        "Windows did not promote hwnd {hwnd_val} to foreground (set_foreground_returned={set_fg_returned}, foreground_before_hwnd={fg_before}, foreground_after_hwnd={fg_after}; foreground lock active ? click window or use Alt+Tab)"
                    ));
                }
                let target = read_window_metadata(hwnd, hwnd_val, actual_pid)?;
                Ok(FocusOutcome {
                    target,
                    foreground_before_hwnd: fg_before,
                    foreground_after_hwnd: fg_after,
                    set_foreground_returned: set_fg_returned,
                    foreground_verified: true,
                })
            }
        }

        fn verify_session_and_target(
            &self,
            target: &TargetWindowSpec,
        ) -> Result<VerifiedTarget, String> {
            set_per_monitor_dpi_aware();
            if target.hwnd == 0 || target.expected_pid == 0 {
                return Err("target hwnd and expected_pid must be non-zero".to_string());
            }
            unsafe {
                let desk = OpenInputDesktop(0, 0, DESKTOP_READOBJECTS);
                if desk.is_null() {
                    return Err(
                        "interactive desktop is unavailable, locked, or on a secure desktop"
                            .to_string(),
                    );
                }
                CloseDesktop(desk);

                let hwnd = target.hwnd as usize as HWND;
                if hwnd.is_null() || IsWindow(hwnd) == 0 {
                    return Err(format!(
                        "unknown or inaccessible target window hwnd: {}",
                        target.hwnd
                    ));
                }
                if IsWindowVisible(hwnd) == 0 {
                    return Err(format!(
                        "target window hwnd {} is hidden and cannot receive input",
                        target.hwnd
                    ));
                }
                if IsIconic(hwnd) != 0 {
                    return Err(format!(
                        "target window hwnd {} is minimized and cannot receive input",
                        target.hwnd
                    ));
                }
                if IsWindowEnabled(hwnd) == 0 {
                    return Err(format!(
                        "target window hwnd {} is disabled and cannot receive input",
                        target.hwnd
                    ));
                }
                if GetForegroundWindow() != hwnd {
                    return Err(format!(
                        "target window hwnd {} is not the foreground window (background input is disallowed)",
                        target.hwnd
                    ));
                }

                let mut actual_pid: DWORD = 0;
                GetWindowThreadProcessId(hwnd, &mut actual_pid);
                if actual_pid == 0 || actual_pid != target.expected_pid {
                    return Err(format!(
                        "target window hwnd {} pid mismatch (expected {}, actual {actual_pid})",
                        target.hwnd, target.expected_pid
                    ));
                }
                ensure_target_not_elevated(actual_pid)?;

                let mut title_buf = [0u16; 256];
                let tlen = GetWindowTextW(hwnd, title_buf.as_mut_ptr(), title_buf.len() as i32);
                let title = if tlen > 0 {
                    utf16_to_string(&title_buf[..tlen as usize])
                } else {
                    String::new()
                };
                let mut cls_buf = [0u16; 256];
                let clen = GetClassNameW(hwnd, cls_buf.as_mut_ptr(), cls_buf.len() as i32);
                let class_name = if clen > 0 {
                    utf16_to_string(&cls_buf[..clen as usize])
                } else {
                    String::new()
                };

                if let Some(ref exp_title) = target.expected_title {
                    if &title != exp_title {
                        return Err(format!(
                            "target window hwnd {} title changed (stale target)",
                            target.hwnd
                        ));
                    }
                }
                if let Some(ref exp_class) = target.expected_class {
                    if &class_name != exp_class {
                        return Err(format!(
                            "target window hwnd {} class_name changed (stale target)",
                            target.hwnd
                        ));
                    }
                }

                let mut rect = RECT::default();
                if GetWindowRect(hwnd, &mut rect) == 0 {
                    return Err(format!("GetWindowRect failed for hwnd {}", target.hwnd));
                }
                let w_i32 = rect
                    .right
                    .checked_sub(rect.left)
                    .ok_or_else(|| "target window width overflow".to_string())?;
                let h_i32 = rect
                    .bottom
                    .checked_sub(rect.top)
                    .ok_or_else(|| "target window height overflow".to_string())?;
                if w_i32 <= 0 || h_i32 <= 0 {
                    return Err(format!(
                        "target window hwnd {} has non-positive dimensions ({w_i32}x{h_i32})",
                        target.hwnd
                    ));
                }
                let bounds_px = RectPx {
                    x: rect.left,
                    y: rect.top,
                    width: w_i32 as u32,
                    height: h_i32 as u32,
                };
                if let Some(exp_bounds) = target.expected_bounds_px {
                    if bounds_px != exp_bounds {
                        return Err(format!(
                            "target window hwnd {} bounds changed (stale target)",
                            target.hwnd
                        ));
                    }
                }
                Ok(VerifiedTarget {
                    hwnd: target.hwnd,
                    pid: actual_pid,
                    title,
                    class_name,
                    bounds_px,
                })
            }
        }

        fn verify_pointer_recipient(
            &self,
            target: &TargetWindowSpec,
            expected_abs_x: i32,
            expected_abs_y: i32,
            expected_bounds: &RectPx,
        ) -> Result<(), String> {
            let fresh = self.verify_session_and_target(target)?;
            if fresh.bounds_px != *expected_bounds {
                return Err(format!(
                    "target window hwnd {} geometry changed before pointer dispatch (failing closed)",
                    target.hwnd
                ));
            }
            unsafe {
                let mut pt = POINT::default();
                if GetCursorPos(&mut pt) == 0 {
                    return Err(
                        "GetCursorPos failed before pointer dispatch (failing closed)".to_string(),
                    );
                }
                if pt.x.abs_diff(expected_abs_x) > 1 || pt.y.abs_diff(expected_abs_y) > 1 {
                    return Err(format!(
                        "actual cursor position ({}, {}) does not match expected target point ({expected_abs_x}, {expected_abs_y})",
                        pt.x, pt.y
                    ));
                }
                crate::policy::resolve_target_point(
                    &fresh.bounds_px,
                    "screen_physical",
                    pt.x,
                    pt.y,
                )
                .map_err(|_| {
                    "actual cursor position is outside fresh target window bounds (failing closed)"
                        .to_string()
                })?;

                let hit = WindowFromPoint(pt);
                if hit.is_null() {
                    return Err(
                        "WindowFromPoint returned null at cursor position (failing closed)"
                            .to_string(),
                    );
                }
                let mut hit_pid: DWORD = 0;
                GetWindowThreadProcessId(hit, &mut hit_pid);
                if hit_pid == 0 || hit_pid != target.expected_pid {
                    return Err(format!(
                        "pointer hit target belongs to unexpected pid {hit_pid} (expected {}; occluded or redirected)",
                        target.expected_pid
                    ));
                }
                let target_hwnd = target.hwnd as usize as HWND;
                let root = GetAncestor(hit, GA_ROOT);
                if hit != target_hwnd && root != target_hwnd {
                    return Err(format!(
                        "pointer hit target does not belong to pinned window hwnd {} or a permitted child (occluded or redirected)",
                        target.hwnd
                    ));
                }
            }
            Ok(())
        }

        fn send_mouse_move(&mut self, abs_x: i32, abs_y: i32) -> Result<(), String> {
            if !self.native_execution_allowed {
                return Err(NATIVE_GATE_MSG.to_string());
            }
            unsafe {
                let vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
                let vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
                let vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
                let vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
                if vw <= 1 || vh <= 1 {
                    return Err("invalid virtual desktop dimensions".to_string());
                }
                let norm_x = (((abs_x - vx) as i64 * 65_535) / (vw - 1) as i64).clamp(0, 65_535);
                let norm_y = (((abs_y - vy) as i64 * 65_535) / (vh - 1) as i64).clamp(0, 65_535);
                let mut inp: INPUT = zeroed();
                inp.r#type = INPUT_MOUSE;
                inp.u.mi = MOUSEINPUT {
                    dx: norm_x as LONG,
                    dy: norm_y as LONG,
                    mouse_data: 0,
                    dw_flags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                    time: 0,
                    dw_extra_info: 0,
                };
                dispatch_inputs(&[inp])
            }
        }

        fn send_mouse_button(&mut self, button: MouseButton, down: bool) -> Result<(), String> {
            if !self.native_execution_allowed {
                return Err(NATIVE_GATE_MSG.to_string());
            }
            let flag = match (button, down) {
                (MouseButton::Left, true) => MOUSEEVENTF_LEFTDOWN,
                (MouseButton::Left, false) => MOUSEEVENTF_LEFTUP,
                (MouseButton::Right, true) => MOUSEEVENTF_RIGHTDOWN,
                (MouseButton::Right, false) => MOUSEEVENTF_RIGHTUP,
                (MouseButton::Middle, true) => MOUSEEVENTF_MIDDLEDOWN,
                (MouseButton::Middle, false) => MOUSEEVENTF_MIDDLEUP,
            };
            unsafe {
                let mut inp: INPUT = zeroed();
                inp.r#type = INPUT_MOUSE;
                inp.u.mi = MOUSEINPUT {
                    dx: 0,
                    dy: 0,
                    mouse_data: 0,
                    dw_flags: flag,
                    time: 0,
                    dw_extra_info: 0,
                };
                dispatch_inputs(&[inp])
            }
        }

        fn send_mouse_scroll(&mut self, delta_x: i32, delta_y: i32) -> Result<(), String> {
            if !self.native_execution_allowed {
                return Err(NATIVE_GATE_MSG.to_string());
            }
            let mut list = Vec::new();
            unsafe {
                if delta_y != 0 {
                    let mut inp: INPUT = zeroed();
                    inp.r#type = INPUT_MOUSE;
                    inp.u.mi = MOUSEINPUT {
                        dx: 0,
                        dy: 0,
                        mouse_data: delta_y as DWORD,
                        dw_flags: MOUSEEVENTF_WHEEL,
                        time: 0,
                        dw_extra_info: 0,
                    };
                    list.push(inp);
                }
                if delta_x != 0 {
                    let mut inp: INPUT = zeroed();
                    inp.r#type = INPUT_MOUSE;
                    inp.u.mi = MOUSEINPUT {
                        dx: 0,
                        dy: 0,
                        mouse_data: delta_x as DWORD,
                        dw_flags: MOUSEEVENTF_HWHEEL,
                        time: 0,
                        dw_extra_info: 0,
                    };
                    list.push(inp);
                }
            }
            dispatch_inputs(&list)
        }

        fn send_key(&mut self, vk: u16, down: bool) -> Result<(), String> {
            if !self.native_execution_allowed {
                return Err(NATIVE_GATE_MSG.to_string());
            }
            unsafe {
                let mut inp: INPUT = zeroed();
                inp.r#type = INPUT_KEYBOARD;
                inp.u.ki = KEYBDINPUT {
                    w_vk: vk,
                    w_scan: 0,
                    dw_flags: if down { 0 } else { KEYEVENTF_KEYUP },
                    time: 0,
                    dw_extra_info: 0,
                };
                dispatch_inputs(&[inp])
            }
        }

        fn send_unicode_char_tap(&mut self, ch: char) -> Result<usize, String> {
            if !self.native_execution_allowed {
                return Err(NATIVE_GATE_MSG.to_string());
            }
            let seq = crate::policy::unicode_tap_utf16_sequence(ch);
            crate::policy::dispatch_unicode_tap_with_release(&seq, |batch| {
                let mut list = Vec::with_capacity(batch.len());
                unsafe {
                    for &(unit, down) in batch {
                        let mut inp: INPUT = zeroed();
                        inp.r#type = INPUT_KEYBOARD;
                        inp.u.ki = KEYBDINPUT {
                            w_vk: 0,
                            w_scan: unit,
                            dw_flags: KEYEVENTF_UNICODE | if down { 0 } else { KEYEVENTF_KEYUP },
                            time: 0,
                            dw_extra_info: 0,
                        };
                        list.push(inp);
                    }
                }
                dispatch_inputs_count(&list)
            })
        }

        fn set_clipboard_text(&mut self, text: &str) -> Result<(), String> {
            LAST_SET_CLIPBOARD_SEQ.store(0, Ordering::Release);
            if !self.native_execution_allowed {
                return Err(NATIVE_GATE_MSG.to_string());
            }
            self.verify_desktop_session()?;
            let utf16 = crate::policy::encode_clipboard_utf16_nul(text)?;
            // 1. Allocate and populate movable global memory BEFORE opening/emptying
            //    the desktop clipboard so allocation/lock failures leave the live clipboard intact.
            let mut mem = allocate_clipboard_utf16_mem(&utf16)?;
            // 2. Create a valid message-only owner HWND (Win32 OpenClipboard(NULL) +
            //    EmptyClipboard sets owner to NULL and causes SetClipboardData to fail).
            let owner = create_clipboard_owner_window()?;
            // 3. Scope ClipboardGuard inside owner's lifetime so CloseClipboard always
            //    executes before DestroyWindow(owner.hwnd).
            {
                let _clipboard = open_clipboard_with_retry(owner.hwnd)?;
                unsafe {
                    if EmptyClipboard() == 0 {
                        return Err(format!(
                            "EmptyClipboard failed (win32 error {})",
                            GetLastError()
                        ));
                    }
                    let res = SetClipboardData(CF_UNICODETEXT, mem.as_handle());
                    if res.is_null() {
                        return Err(format!(
                            "SetClipboardData(CF_UNICODETEXT) failed (win32 error {})",
                            GetLastError()
                        ));
                    }
                    // Ownership of HGLOBAL transferred to Windows on success; do not GlobalFree.
                    mem.disarm();
                    // Capture sequence number while still holding the clipboard lock.
                    let seq = GetClipboardSequenceNumber();
                    LAST_SET_CLIPBOARD_SEQ.store(seq, Ordering::Release);
                }
            }
            drop(owner);
            Ok(())
        }

        fn get_clipboard_text(&self) -> Result<Option<String>, String> {
            if !self.native_execution_allowed {
                return Err(NATIVE_GATE_MSG.to_string());
            }
            self.verify_desktop_session()?;
            let _guard = open_clipboard_with_retry(ptr::null_mut())?;
            unsafe {
                if IsClipboardFormatAvailable(CF_UNICODETEXT) == 0 {
                    return Ok(None);
                }
                let hmem = GetClipboardData(CF_UNICODETEXT);
                if hmem.is_null() {
                    return Ok(None);
                }
                let size_bytes = GlobalSize(hmem);
                if size_bytes < size_of::<u16>() {
                    return Ok(None);
                }
                let src = GlobalLock(hmem) as *const u16;
                if src.is_null() {
                    return Err(format!(
                        "GlobalLock failed while reading clipboard (win32 error {})",
                        GetLastError()
                    ));
                }
                let total_units = size_bytes / size_of::<u16>();
                let max_scan_units = crate::policy::MAX_CLIPBOARD_BYTES.saturating_add(1);
                let scan_len = total_units.min(max_scan_units);
                let slice = std::slice::from_raw_parts(src, scan_len);
                let nul_pos = slice.iter().position(|&u| u == 0);
                let units = if nul_pos.is_none() && total_units >= max_scan_units {
                    let _ = GlobalUnlock(hmem);
                    return Err(format!(
                        "clipboard text exceeds maximum size ({} UTF-8 bytes)",
                        crate::policy::MAX_CLIPBOARD_BYTES
                    ));
                } else {
                    slice[..nul_pos.unwrap_or(slice.len())].to_vec()
                };
                let _ = GlobalUnlock(hmem);
                                crate::policy::decode_clipboard_utf16_nul(&units).map(Some)
            }
        }

        fn uia_set_value(
            &mut self,
            target: &TargetWindowSpec,
            selector: &UiaControlSelector,
            value: &str,
            timeout_ms: u64,
            preflight: &NonInterferencePreflight,
            pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
        ) -> Result<UiaPreflightOutcome<(VerifiedTarget, bool, UiaSetValueOutcome)>, String> {
            if !self.native_execution_allowed {
                return Err(NATIVE_GATE_MSG.to_string());
            }
            let (verified, was_fg) = verify_target_identity_no_fg(target)?;
            let denial_slot: std::cell::RefCell<Option<NonInterferenceDenial>> = std::cell::RefCell::new(None);
            let combined_recheck = || -> Result<(), String> {
                pre_mutate_recheck()?;
                let _ = verify_target_identity_no_fg(target)?;
                if preflight.is_enabled() {
                    let activity = query_session_activity_status();
                    if let Err(denial) = evaluate_non_interference_preflight(
                        &activity,
                        verified.hwnd,
                        preflight,
                        "pre_mutation_recheck",
                    ) {
                        let reason = denial.reason;
                        *denial_slot.borrow_mut() = Some(denial);
                        return Err(format!("non-interference preflight denied ({reason})"));
                    }
                }
                Ok(())
            };
            let fg_before = unsafe { GetForegroundWindow() as usize as u64 };
            let res = crate::uia::uia_set_value_native(verified.hwnd, selector, value, timeout_ms, &combined_recheck);
            if let Some(denial) = denial_slot.into_inner() {
                return Ok(UiaPreflightOutcome::Denied(denial));
            }
            let mut outcome = res?;
            let fg_after = unsafe { GetForegroundWindow() as usize as u64 };
            outcome.foreground_before_hwnd = fg_before;
            outcome.foreground_after_hwnd = fg_after;
            outcome.foreground_changed = fg_before != fg_after;
            Ok(UiaPreflightOutcome::Executed((verified, was_fg, outcome)))
        }

        fn uia_invoke(
            &mut self,
            target: &TargetWindowSpec,
            selector: &UiaControlSelector,
            timeout_ms: u64,
            preflight: &NonInterferencePreflight,
            pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
        ) -> Result<UiaPreflightOutcome<(VerifiedTarget, bool, UiaInvokeOutcome)>, String> {
            if !self.native_execution_allowed {
                return Err(NATIVE_GATE_MSG.to_string());
            }
            let (verified, was_fg) = verify_target_identity_no_fg(target)?;
            let denial_slot: std::cell::RefCell<Option<NonInterferenceDenial>> = std::cell::RefCell::new(None);
            let combined_recheck = || -> Result<(), String> {
                pre_mutate_recheck()?;
                let _ = verify_target_identity_no_fg(target)?;
                if preflight.is_enabled() {
                    let activity = query_session_activity_status();
                    if let Err(denial) = evaluate_non_interference_preflight(
                        &activity,
                        verified.hwnd,
                        preflight,
                        "pre_mutation_recheck",
                    ) {
                        let reason = denial.reason;
                        *denial_slot.borrow_mut() = Some(denial);
                        return Err(format!("non-interference preflight denied ({reason})"));
                    }
                }
                Ok(())
            };
            let fg_before = unsafe { GetForegroundWindow() as usize as u64 };
            let res = crate::uia::uia_invoke_native(verified.hwnd, selector, timeout_ms, &combined_recheck);
            if let Some(denial) = denial_slot.into_inner() {
                return Ok(UiaPreflightOutcome::Denied(denial));
            }
            let mut outcome = res?;
            let fg_after = unsafe { GetForegroundWindow() as usize as u64 };
            outcome.foreground_before_hwnd = fg_before;
            outcome.foreground_after_hwnd = fg_after;
            outcome.foreground_changed = fg_before != fg_after;
            Ok(UiaPreflightOutcome::Executed((verified, was_fg, outcome)))
        }

        fn uia_toggle(
            &mut self,
            target: &TargetWindowSpec,
            selector: &UiaControlSelector,
            timeout_ms: u64,
            preflight: &NonInterferencePreflight,
            pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
        ) -> Result<UiaPreflightOutcome<(VerifiedTarget, bool, UiaToggleOutcome)>, String> {
            let (verified, was_fg) = verify_target_identity_no_fg(target)?;
            let denial_slot: std::cell::RefCell<Option<NonInterferenceDenial>> =
                std::cell::RefCell::new(None);
            let combined_recheck = || -> Result<(), String> {
                pre_mutate_recheck()?;
                let (_fresh, _) = verify_target_identity_no_fg(target)?;
                if preflight.is_enabled() {
                    let activity = query_session_activity_status();
                    if let Err(denial) = evaluate_non_interference_preflight(
                        &activity, target.hwnd, preflight, "pre_mutation_recheck",
                    ) {
                        *denial_slot.borrow_mut() = Some(denial);
                        return Err("__smh_preflight_denied__".to_string());
                    }
                }
                Ok(())
            };
            let fg_before = unsafe { GetForegroundWindow() as usize as u64 };
            let res = crate::uia::uia_toggle_native(verified.hwnd, selector, timeout_ms, &combined_recheck);
            if let Some(denial) = denial_slot.into_inner() {
                return Ok(UiaPreflightOutcome::Denied(denial));
            }
            let mut outcome = res?;
            let fg_after = unsafe { GetForegroundWindow() as usize as u64 };
            outcome.foreground_before_hwnd = fg_before;
            outcome.foreground_after_hwnd = fg_after;
            outcome.foreground_changed = fg_before != fg_after;
            Ok(UiaPreflightOutcome::Executed((verified, was_fg, outcome)))
        }

        fn uia_select(
            &mut self,
            target: &TargetWindowSpec,
            selector: &UiaControlSelector,
            timeout_ms: u64,
            preflight: &NonInterferencePreflight,
            pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
        ) -> Result<UiaPreflightOutcome<(VerifiedTarget, bool, UiaSelectOutcome)>, String> {
            let (verified, was_fg) = verify_target_identity_no_fg(target)?;
            let denial_slot: std::cell::RefCell<Option<NonInterferenceDenial>> =
                std::cell::RefCell::new(None);
            let combined_recheck = || -> Result<(), String> {
                pre_mutate_recheck()?;
                let (_fresh, _) = verify_target_identity_no_fg(target)?;
                if preflight.is_enabled() {
                    let activity = query_session_activity_status();
                    if let Err(denial) = evaluate_non_interference_preflight(
                        &activity, target.hwnd, preflight, "pre_mutation_recheck",
                    ) {
                        *denial_slot.borrow_mut() = Some(denial);
                        return Err("__smh_preflight_denied__".to_string());
                    }
                }
                Ok(())
            };
            let fg_before = unsafe { GetForegroundWindow() as usize as u64 };
            let res = crate::uia::uia_select_native(verified.hwnd, selector, timeout_ms, &combined_recheck);
            if let Some(denial) = denial_slot.into_inner() {
                return Ok(UiaPreflightOutcome::Denied(denial));
            }
            let mut outcome = res?;
            let fg_after = unsafe { GetForegroundWindow() as usize as u64 };
            outcome.foreground_before_hwnd = fg_before;
            outcome.foreground_after_hwnd = fg_after;
            outcome.foreground_changed = fg_before != fg_after;
            Ok(UiaPreflightOutcome::Executed((verified, was_fg, outcome)))
        }

        fn uia_expand_collapse(
            &mut self,
            target: &TargetWindowSpec,
            selector: &UiaControlSelector,
            action: &str,
            timeout_ms: u64,
            preflight: &NonInterferencePreflight,
            pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
        ) -> Result<UiaPreflightOutcome<(VerifiedTarget, bool, UiaExpandCollapseOutcome)>, String> {
            let (verified, was_fg) = verify_target_identity_no_fg(target)?;
            let denial_slot: std::cell::RefCell<Option<NonInterferenceDenial>> = std::cell::RefCell::new(None);
            let combined_recheck = || -> Result<(), String> {
                pre_mutate_recheck()?;
                let (_fresh, _) = verify_target_identity_no_fg(target)?;
                if preflight.is_enabled() {
                    let activity = query_session_activity_status();
                    if let Err(denial) = evaluate_non_interference_preflight(&activity, target.hwnd, preflight, "pre_mutation_recheck") {
                        *denial_slot.borrow_mut() = Some(denial);
                        return Err("__smh_preflight_denied__".to_string());
                    }
                }
                Ok(())
            };
            let fg_before = unsafe { GetForegroundWindow() as usize as u64 };
            let res = crate::uia::uia_expand_collapse_native(verified.hwnd, selector, action, timeout_ms, &combined_recheck);
            if let Some(denial) = denial_slot.into_inner() { return Ok(UiaPreflightOutcome::Denied(denial)); }
            let mut outcome = res?;
            let fg_after = unsafe { GetForegroundWindow() as usize as u64 };
            outcome.foreground_before_hwnd = fg_before;
            outcome.foreground_after_hwnd = fg_after;
            outcome.foreground_changed = fg_before != fg_after;
            Ok(UiaPreflightOutcome::Executed((verified, was_fg, outcome)))
        }

        fn uia_scroll(
            &mut self,
            target: &TargetWindowSpec,
            selector: &UiaControlSelector,
            horizontal: smh_windows_uia_patterns::ScrollAmount,
            vertical: smh_windows_uia_patterns::ScrollAmount,
            timeout_ms: u64,
            preflight: &NonInterferencePreflight,
            pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
        ) -> Result<UiaPreflightOutcome<(VerifiedTarget, bool, UiaScrollOutcome)>, String> {
            let (verified, was_fg) = verify_target_identity_no_fg(target)?;
            let denial_slot: std::cell::RefCell<Option<NonInterferenceDenial>> = std::cell::RefCell::new(None);
            let combined_recheck = || -> Result<(), String> {
                pre_mutate_recheck()?;
                let (_fresh, _) = verify_target_identity_no_fg(target)?;
                if preflight.is_enabled() {
                    let activity = query_session_activity_status();
                    if let Err(denial) = evaluate_non_interference_preflight(&activity, target.hwnd, preflight, "pre_mutation_recheck") {
                        *denial_slot.borrow_mut() = Some(denial);
                        return Err("__smh_preflight_denied__".to_string());
                    }
                }
                Ok(())
            };
            let fg_before = unsafe { GetForegroundWindow() as usize as u64 };
            let res = crate::uia::uia_scroll_native(verified.hwnd, selector, horizontal, vertical, timeout_ms, &combined_recheck);
            if let Some(denial) = denial_slot.into_inner() { return Ok(UiaPreflightOutcome::Denied(denial)); }
            let mut outcome = res?;
            let fg_after = unsafe { GetForegroundWindow() as usize as u64 };
            outcome.foreground_before_hwnd = fg_before;
            outcome.foreground_after_hwnd = fg_after;
            outcome.foreground_changed = fg_before != fg_after;
            Ok(UiaPreflightOutcome::Executed((verified, was_fg, outcome)))
        }

        fn uia_scroll_into_view(
            &mut self,
            target: &TargetWindowSpec,
            selector: &UiaControlSelector,
            timeout_ms: u64,
            preflight: &NonInterferencePreflight,
            pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
        ) -> Result<UiaPreflightOutcome<(VerifiedTarget, bool, UiaScrollIntoViewOutcome)>, String> {
            let (verified, was_fg) = verify_target_identity_no_fg(target)?;
            let denial_slot: std::cell::RefCell<Option<NonInterferenceDenial>> = std::cell::RefCell::new(None);
            let combined_recheck = || -> Result<(), String> {
                pre_mutate_recheck()?;
                let (_fresh, _) = verify_target_identity_no_fg(target)?;
                if preflight.is_enabled() {
                    let activity = query_session_activity_status();
                    if let Err(denial) = evaluate_non_interference_preflight(&activity, target.hwnd, preflight, "pre_mutation_recheck") {
                        *denial_slot.borrow_mut() = Some(denial);
                        return Err("__smh_preflight_denied__".to_string());
                    }
                }
                Ok(())
            };
            let fg_before = unsafe { GetForegroundWindow() as usize as u64 };
            let res = crate::uia::uia_scroll_into_view_native(verified.hwnd, selector, timeout_ms, &combined_recheck);
            if let Some(denial) = denial_slot.into_inner() { return Ok(UiaPreflightOutcome::Denied(denial)); }
            let mut outcome = res?;
            let fg_after = unsafe { GetForegroundWindow() as usize as u64 };
            outcome.foreground_before_hwnd = fg_before;
            outcome.foreground_after_hwnd = fg_after;
            outcome.foreground_changed = fg_before != fg_after;
            Ok(UiaPreflightOutcome::Executed((verified, was_fg, outcome)))
        }

        fn uia_realize_item(
            &mut self,
            target: &TargetWindowSpec,
            container_selector: &UiaControlSelector,
            item_selector: &UiaControlSelector,
            timeout_ms: u64,
            preflight: &NonInterferencePreflight,
            pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
        ) -> Result<UiaPreflightOutcome<(VerifiedTarget, bool, UiaRealizeItemOutcome)>, String> {
            let (verified, was_fg) = verify_target_identity_no_fg(target)?;
            let denial_slot: std::cell::RefCell<Option<NonInterferenceDenial>> = std::cell::RefCell::new(None);
            let combined_recheck = || -> Result<(), String> {
                pre_mutate_recheck()?;
                let (_fresh, _) = verify_target_identity_no_fg(target)?;
                if preflight.is_enabled() {
                    let activity = query_session_activity_status();
                    if let Err(denial) = evaluate_non_interference_preflight(&activity, target.hwnd, preflight, "pre_mutation_recheck") {
                        *denial_slot.borrow_mut() = Some(denial);
                        return Err("__smh_preflight_denied__".to_string());
                    }
                }
                Ok(())
            };
            let fg_before = unsafe { GetForegroundWindow() as usize as u64 };
            let res = crate::uia::uia_realize_item_native(verified.hwnd, container_selector, item_selector, timeout_ms, &combined_recheck);
            if let Some(denial) = denial_slot.into_inner() { return Ok(UiaPreflightOutcome::Denied(denial)); }
            let mut outcome = res?;
            let fg_after = unsafe { GetForegroundWindow() as usize as u64 };
            outcome.foreground_before_hwnd = fg_before;
            outcome.foreground_after_hwnd = fg_after;
            outcome.foreground_changed = fg_before != fg_after;
            Ok(UiaPreflightOutcome::Executed((verified, was_fg, outcome)))
        }

        fn uia_set_range_value(
            &mut self,
            target: &TargetWindowSpec,
            selector: &UiaControlSelector,
            value: f64,
            timeout_ms: u64,
            preflight: &NonInterferencePreflight,
            pre_mutate_recheck: &dyn Fn() -> Result<(), String>,
        ) -> Result<UiaPreflightOutcome<(VerifiedTarget, bool, UiaSetRangeValueOutcome)>, String> {
            let (verified, was_fg) = verify_target_identity_no_fg(target)?;
            let denial_slot: std::cell::RefCell<Option<NonInterferenceDenial>> = std::cell::RefCell::new(None);
            let combined_recheck = || -> Result<(), String> {
                pre_mutate_recheck()?;
                let (_fresh, _) = verify_target_identity_no_fg(target)?;
                if preflight.is_enabled() {
                    let activity = query_session_activity_status();
                    if let Err(denial) = evaluate_non_interference_preflight(&activity, target.hwnd, preflight, "pre_mutation_recheck") {
                        *denial_slot.borrow_mut() = Some(denial);
                        return Err("__smh_preflight_denied__".to_string());
                    }
                }
                Ok(())
            };
            let fg_before = unsafe { GetForegroundWindow() as usize as u64 };
            let res = crate::uia::uia_set_range_value_native(verified.hwnd, selector, value, timeout_ms, &combined_recheck);
            if let Some(denial) = denial_slot.into_inner() { return Ok(UiaPreflightOutcome::Denied(denial)); }
            let mut outcome = res?;
            let fg_after = unsafe { GetForegroundWindow() as usize as u64 };
            outcome.foreground_before_hwnd = fg_before;
            outcome.foreground_after_hwnd = fg_after;
            outcome.foreground_changed = fg_before != fg_after;
            Ok(UiaPreflightOutcome::Executed((verified, was_fg, outcome)))
        }        fn observe_uia_control_value_fresh(
            &self,
            target: &TargetWindowSpec,
            selector: &UiaControlSelector,
            expected_value: &str,
            opts: &UiaSetValueObserveOpts,
        ) -> UiaValueObservation {
            if !self.native_execution_allowed {
                return crate::uia::value_observation_error("error", expected_value, 0, NATIVE_GATE_MSG.to_string());
            }
            let verified = match verify_target_identity_no_fg(target) {
                Ok((v, _)) => v,
                Err(e) => return crate::uia::value_observation_error("error", expected_value, 0, e),
            };
            crate::uia::observe_control_value_fresh_native(verified.hwnd, selector, expected_value, opts)
        }

        fn observe_uia_window_summary_fresh(
            &self,
            target: &TargetWindowSpec,
            opts: &UiaInvokeObserveOpts,
        ) -> UiaWindowObservation {
            if !self.native_execution_allowed {
                return crate::uia::window_observation_error("error", opts.has_filters(), 0, NATIVE_GATE_MSG.to_string());
            }
            let verified = match verify_target_identity_no_fg(target) {
                Ok((v, _)) => v,
                Err(e) => return crate::uia::window_observation_error("error", opts.has_filters(), 0, e),
            };
            crate::uia::observe_window_summary_fresh_native(verified.hwnd, opts)
        }
    }

    fn query_session_activity_status() -> SessionActivityStatus {
        unsafe {
            let fg = GetForegroundWindow();
            let foreground_hwnd = fg as usize as u64;
            let foreground_pid = if !fg.is_null() {
                let mut pid: DWORD = 0;
                GetWindowThreadProcessId(fg, &mut pid);
                if pid > 0 { Some(pid) } else { None }
            } else {
                None
            };
            let mut lii = LASTINPUTINFO {
                cb_size: std::mem::size_of::<LASTINPUTINFO>() as UINT,
                dw_time: 0,
            };
            let session_idle_ms = if GetLastInputInfo(&mut lii) != 0 {
                let now_tick = GetTickCount();
                compute_wrapping_tick_idle_ms(now_tick, lii.dw_time)
            } else {
                None
            };
            SessionActivityStatus {
                foreground_hwnd,
                foreground_pid,
                session_idle_ms,
                idle_source: "win32_get_last_input_info_wrapping_u32",
                idle_includes_injected_input: true,
                idle_non_atomic_hint: true,
            }
        }
    }

    fn verify_target_identity_no_fg(target: &TargetWindowSpec) -> Result<(VerifiedTarget, bool), String> {
        set_per_monitor_dpi_aware();
        unsafe {
            let desk = OpenInputDesktop(0, 0, DESKTOP_READOBJECTS);
            if desk.is_null() {
                return Err("interactive desktop is unavailable, locked, or on a secure desktop".to_string());
            }
            let _ = CloseDesktop(desk);

            let hwnd = target.hwnd as usize as HWND;
            if hwnd.is_null() || IsWindow(hwnd) == 0 {
                return Err(format!("target window hwnd {} does not exist", target.hwnd));
            }
            if IsWindowVisible(hwnd) == 0 {
                return Err(format!("target window hwnd {} is not visible", target.hwnd));
            }
            if IsIconic(hwnd) != 0 {
                return Err(format!("target window hwnd {} is minimized", target.hwnd));
            }
            if IsWindowEnabled(hwnd) == 0 {
                return Err(format!("target window hwnd {} is disabled", target.hwnd));
            }
            let was_fg = GetForegroundWindow() == hwnd;

            let mut actual_pid: DWORD = 0;
            GetWindowThreadProcessId(hwnd, &mut actual_pid);
            if actual_pid == 0 || actual_pid != target.expected_pid {
                return Err(format!(
                    "target window hwnd {} pid mismatch: actual {actual_pid}, expected {}",
                    target.hwnd, target.expected_pid
                ));
            }
            ensure_target_not_elevated(actual_pid)?;

            let mut title_buf = [0u16; 256];
            let tlen = GetWindowTextW(hwnd, title_buf.as_mut_ptr(), title_buf.len() as i32);
            let title = if tlen > 0 { utf16_to_string(&title_buf[..tlen as usize]) } else { String::new() };
            let mut class_buf = [0u16; 256];
            let clen = GetClassNameW(hwnd, class_buf.as_mut_ptr(), class_buf.len() as i32);
            let class_name = if clen > 0 { utf16_to_string(&class_buf[..clen as usize]) } else { String::new() };
            if let Some(ref exp_title) = target.expected_title {
                if &title != exp_title {
                    return Err(format!("target window hwnd {} title changed (stale target)", target.hwnd));
                }
            }
            if let Some(ref exp_class) = target.expected_class {
                if &class_name != exp_class {
                    return Err(format!("target window hwnd {} class_name changed (stale target)", target.hwnd));
                }
            }

            let mut rect = RECT::default();
            if GetWindowRect(hwnd, &mut rect) == 0 {
                return Err(format!("GetWindowRect failed for hwnd {}", target.hwnd));
            }
            let w_i32 = rect.right.checked_sub(rect.left).ok_or_else(|| "target window width overflow".to_string())?;
            let h_i32 = rect.bottom.checked_sub(rect.top).ok_or_else(|| "target window height overflow".to_string())?;
            if w_i32 <= 0 || h_i32 <= 0 {
                return Err(format!("target window hwnd {} has non-positive dimensions ({w_i32}x{h_i32})", target.hwnd));
            }
            let bounds_px = RectPx { x: rect.left, y: rect.top, width: w_i32 as u32, height: h_i32 as u32 };
            if let Some(exp_bounds) = target.expected_bounds_px {
                if bounds_px != exp_bounds {
                    return Err(format!("target window hwnd {} bounds changed (stale target)", target.hwnd));
                }
            }
            Ok((VerifiedTarget { hwnd: target.hwnd, pid: actual_pid, title, class_name, bounds_px }, was_fg))
        }
    }

    struct GlobalMemGuard {
        hmem: HANDLE,
    }

    impl GlobalMemGuard {
        fn as_handle(&self) -> HANDLE {
            self.hmem
        }

        fn disarm(&mut self) {
            self.hmem = ptr::null_mut();
        }
    }

    impl Drop for GlobalMemGuard {
        fn drop(&mut self) {
            if !self.hmem.is_null() {
                unsafe {
                    let _ = GlobalFree(self.hmem);
                }
                self.hmem = ptr::null_mut();
            }
        }
    }

    fn allocate_clipboard_utf16_mem(utf16: &[u16]) -> Result<GlobalMemGuard, String> {
        let byte_len = utf16
            .len()
            .checked_mul(size_of::<u16>())
            .ok_or_else(|| "clipboard buffer size overflow".to_string())?;
        if byte_len == 0 {
            return Err("clipboard UTF-16 buffer must include NUL terminator".to_string());
        }
        unsafe {
            let hmem = GlobalAlloc(GMEM_MOVEABLE, byte_len);
            if hmem.is_null() {
                return Err(format!(
                    "GlobalAlloc failed for clipboard text (win32 error {})",
                    GetLastError()
                ));
            }
            let guard = GlobalMemGuard { hmem };
            let dst = GlobalLock(guard.as_handle()) as *mut u16;
            if dst.is_null() {
                return Err(format!(
                    "GlobalLock failed for clipboard text (win32 error {})",
                    GetLastError()
                ));
            }
            ptr::copy_nonoverlapping(utf16.as_ptr(), dst, utf16.len());
            let _ = GlobalUnlock(guard.as_handle());
            Ok(guard)
        }
    }

    struct MessageWindowGuard {
        hwnd: HWND,
    }

    impl Drop for MessageWindowGuard {
        fn drop(&mut self) {
            if !self.hwnd.is_null() {
                unsafe {
                    let _ = DestroyWindow(self.hwnd);
                }
                self.hwnd = ptr::null_mut();
            }
        }
    }

    /// Creates a hidden message-only window (`HWND_MESSAGE`) using the built-in `STATIC`
    /// system class so `OpenClipboard(hwnd)` + `EmptyClipboard()` establishes a valid
    /// non-NULL clipboard owner as required by Win32 `SetClipboardData`.
    fn create_clipboard_owner_window() -> Result<MessageWindowGuard, String> {
        // "STATIC\0" in UTF-16
        const STATIC_CLASS: [u16; 7] = [
            b'S' as u16,
            b'T' as u16,
            b'A' as u16,
            b'T' as u16,
            b'I' as u16,
            b'C' as u16,
            0,
        ];
        unsafe {
            let hwnd = CreateWindowExW(
                0,
                STATIC_CLASS.as_ptr(),
                ptr::null(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            );
            if hwnd.is_null() {
                return Err(format!(
                    "CreateWindowExW(HWND_MESSAGE) failed for clipboard owner (win32 error {})",
                    GetLastError()
                ));
            }
            Ok(MessageWindowGuard { hwnd })
        }
    }

    struct ClipboardGuard;

    impl Drop for ClipboardGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseClipboard();
            }
        }
    }

    fn open_clipboard_with_retry(owner_hwnd: HWND) -> Result<ClipboardGuard, String> {
        let mut last_err: DWORD = 0;
        for attempt in 0..CLIPBOARD_OPEN_RETRIES {
            unsafe {
                if OpenClipboard(owner_hwnd) != 0 {
                    return Ok(ClipboardGuard);
                }
                last_err = GetLastError();
            }
            if attempt + 1 < CLIPBOARD_OPEN_RETRIES {
                std::thread::sleep(std::time::Duration::from_millis(CLIPBOARD_OPEN_RETRY_MS));
            }
        }
        Err(format!(
            "OpenClipboard failed after {CLIPBOARD_OPEN_RETRIES} attempts (clipboard busy or inaccessible, win32 error {last_err})"
        ))
    }

    #[cfg(test)]
    mod win_tests {
        use super::*;

        #[test]
        fn clipboard_owner_message_window_creates_valid_hwnd_and_destroys_on_drop() {
            // Exercises real Win32 message-only HWND lifecycle without touching the live clipboard.
            let owner = create_clipboard_owner_window().expect("create message-only HWND");
            let raw_hwnd = owner.hwnd;
            assert!(!raw_hwnd.is_null());
            unsafe {
                assert_ne!(IsWindow(raw_hwnd), 0);
                assert_eq!(IsWindowVisible(raw_hwnd), 0);
            }
            drop(owner);
            unsafe {
                assert_eq!(IsWindow(raw_hwnd), 0);
            }
        }

        #[test]
        fn clipboard_global_mem_populates_exact_utf16_nul_and_frees_on_drop() {
            // Exercises real Win32 GMEM_MOVEABLE allocation/populate/unlock/free without touching the live clipboard.
            let sample = "Line 1\n\u{0633}\u{0644}\u{0627}\u{0645} \u{1F680}\r\nLine 3";
            let utf16 = crate::policy::encode_clipboard_utf16_nul(sample).unwrap();
            let mem = allocate_clipboard_utf16_mem(&utf16).expect("allocate movable memory");
            unsafe {
                let hmem = mem.as_handle();
                assert!(!hmem.is_null());
                assert!(GlobalSize(hmem) >= utf16.len() * size_of::<u16>());
                let ptr = GlobalLock(hmem) as *const u16;
                assert!(!ptr.is_null());
                let copied = std::slice::from_raw_parts(ptr, utf16.len()).to_vec();
                let _ = GlobalUnlock(hmem);
                assert_eq!(copied, utf16);
                assert_eq!(
                    crate::policy::decode_clipboard_utf16_nul(&copied).unwrap(),
                    sample
                );
            }
            // Drop calls GlobalFree cleanly since ownership was not transferred.
            drop(mem);
        }
    }
}
