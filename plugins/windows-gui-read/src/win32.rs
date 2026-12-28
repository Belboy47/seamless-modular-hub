//! Read-only Windows GUI inspection backend (displays, windows, bounded screen capture).
//! Compiles on Windows via Win32 user32/gdi32/shcore FFI and returns explicit unsupported
//! errors on non-Windows hosts. Mutating input operations are intentionally absent.

use crate::codec::RawRgbImage;
use crate::uia::{ControlStateInspection, ControlValueVerification, InspectControlStateRequest, InspectWindowOptions, VerifyControlValueRequest, WindowTextInspection};
use serde::{Deserialize, Serialize};

/// Maximum single-axis capture dimension in physical pixels (covers up to 8K).
pub const MAX_CAPTURE_DIM_PX: u32 = 8_192;
/// Maximum raw pixel count acquired before any GDI bitmap or readback allocation
/// (33,554,432 px = 32 Mi pixels; covers 7680x4320 = 33,177,600 px).
pub const MAX_CAPTURE_PIXELS: usize = 33_554_432;
/// Maximum raw BGRA readback buffer size (128 MiB).
pub const MAX_CAPTURE_RAW_BGRA_BYTES: usize = MAX_CAPTURE_PIXELS * 4;
/// Maximum raw RGB intermediate buffer size (96 MiB).
pub const MAX_CAPTURE_RAW_RGB_BYTES: usize = MAX_CAPTURE_PIXELS * 3;

/// Validates capture dimensions and computes `(pixel_count, bgra_bytes, rgb_bytes)`
/// using checked arithmetic BEFORE allocating any GDI bitmap or pixel buffers.
pub fn validate_capture_bounds(rect: &RectPx) -> Result<(usize, usize, usize), String> {
    if rect.width == 0 || rect.height == 0 {
        return Err("capture target has zero dimensions".to_string());
    }
    if rect.width > MAX_CAPTURE_DIM_PX || rect.height > MAX_CAPTURE_DIM_PX {
        return Err(format!(
            "capture target dimensions {}x{} exceed maximum allowed {}px per side",
            rect.width, rect.height, MAX_CAPTURE_DIM_PX
        ));
    }
    let pixel_count = (rect.width as usize)
        .checked_mul(rect.height as usize)
        .ok_or_else(|| "capture target pixel count overflow".to_string())?;
    if pixel_count > MAX_CAPTURE_PIXELS {
        return Err(format!(
            "capture target pixel count {} ({}x{}) exceeds maximum allowed {} pixels",
            pixel_count, rect.width, rect.height, MAX_CAPTURE_PIXELS
        ));
    }
    let bgra_bytes = pixel_count
        .checked_mul(4)
        .filter(|&b| b <= MAX_CAPTURE_RAW_BGRA_BYTES)
        .ok_or_else(|| {
            format!(
                "capture target raw BGRA size exceeds maximum allowed {} bytes",
                MAX_CAPTURE_RAW_BGRA_BYTES
            )
        })?;
    let rgb_bytes = pixel_count
        .checked_mul(3)
        .filter(|&b| b <= MAX_CAPTURE_RAW_RGB_BYTES)
        .ok_or_else(|| {
            format!(
                "capture target raw RGB size exceeds maximum allowed {} bytes",
                MAX_CAPTURE_RAW_RGB_BYTES
            )
        })?;
    Ok((pixel_count, bgra_bytes, rgb_bytes))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RectPx {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct DisplayInfo {
    pub id: String,
    pub name: String,
    pub is_primary: bool,
    pub bounds_px: RectPx,
    pub dpi_x: u32,
    pub dpi_y: u32,
    pub scale_factor: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct WindowInfo {
    pub hwnd: u64,
    pub title: String,
    pub class_name: String,
    pub pid: u32,
    pub display_id: Option<String>,
    pub bounds_px: RectPx,
    pub dpi: u32,
    pub scale_factor: f64,
    pub is_minimized: bool,
    pub is_visible: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WindowDpiAwareness {
    Unaware,
    SystemAware,
    PerMonitorAware,
    Unknown,
}

impl WindowDpiAwareness {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unaware => "unaware",
            Self::SystemAware => "system_aware",
            Self::PerMonitorAware => "per_monitor_aware",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WindowGeometryMeta {
    pub window_rect_px: RectPx,
    pub dwm_extended_frame_bounds_px: Option<RectPx>,
    pub window_dpi: u32,
    pub monitor_dpi: u32,
    pub dpi_awareness: WindowDpiAwareness,
    pub dpi_virtualized: bool,
    pub bitmap_origin_source: &'static str,
    pub coordinate_mapping_status: &'static str,
    pub coordinate_mapping_reliable: bool,
    pub coordinate_mapping_note: Option<String>,
    pub recommended_backend: Option<&'static str>,
}

pub fn is_dpi_virtualized(awareness: WindowDpiAwareness, window_dpi: u32, monitor_dpi: u32) -> bool {
    match awareness {
        WindowDpiAwareness::Unaware => {
            monitor_dpi > 96 || (window_dpi > 0 && monitor_dpi > 0 && window_dpi != monitor_dpi)
        }
        WindowDpiAwareness::SystemAware => {
            window_dpi > 0 && monitor_dpi > 0 && window_dpi != monitor_dpi
        }
        WindowDpiAwareness::PerMonitorAware | WindowDpiAwareness::Unknown => false,
    }
}

pub fn resolve_gdi_window_geometry(
    window_rect: &RectPx,
    dwm_bounds: Option<&RectPx>,
    image_w: u32,
    image_h: u32,
    window_dpi: u32,
    monitor_dpi: u32,
    awareness: WindowDpiAwareness,
) -> (RectPx, WindowGeometryMeta) {
    let dpi_virtualized = is_dpi_virtualized(awareness, window_dpi, monitor_dpi);
    let size_ok = image_w == window_rect.width && image_h == window_rect.height;
    let (status, reliable, note, rec) = if dpi_virtualized {
        (
            "uncertain_dpi_virtualized_gdi",
            false,
            Some(format!(
                "GDI PrintWindow on a DPI-virtualized window (awareness={}, window_dpi={window_dpi}, monitor_dpi={monitor_dpi}) renders logical-DPI pixels into the top-left of a physical-sized bitmap; physical screen coordinate mapping is not 1:1. Retry with capture_backend='wgc' for DWM-composited physical geometry.",
                awareness.as_str()
            )),
            Some("wgc"),
        )
    } else if !size_ok {
        (
            "uncertain_size_mismatch",
            false,
            Some(format!(
                "GDI PrintWindow buffer ({image_w}x{image_h}) does not match GetWindowRect ({}x{}); physical coordinate mapping is unverified. Retry with capture_backend='wgc'.",
                window_rect.width, window_rect.height
            )),
            Some("wgc"),
        )
    } else {
        ("verified", true, None, None)
    };
    let meta = WindowGeometryMeta {
        window_rect_px: window_rect.clone(),
        dwm_extended_frame_bounds_px: dwm_bounds.cloned(),
        window_dpi,
        monitor_dpi,
        dpi_awareness: awareness,
        dpi_virtualized,
        bitmap_origin_source: if size_ok { "get_window_rect" } else { "unverified_size_mismatch" },
        coordinate_mapping_status: status,
        coordinate_mapping_reliable: reliable,
        coordinate_mapping_note: note,
        recommended_backend: rec,
    };
    (window_rect.clone(), meta)
}

#[cfg_attr(not(all(windows, feature = "gpu-capture")), allow(dead_code))]
pub fn resolve_wgc_window_geometry(
    window_rect: &RectPx,
    dwm_bounds: Option<&RectPx>,
    image_w: u32,
    image_h: u32,
    window_dpi: u32,
    monitor_dpi: u32,
    awareness: WindowDpiAwareness,
) -> (RectPx, WindowGeometryMeta) {
    let dpi_virtualized = is_dpi_virtualized(awareness, window_dpi, monitor_dpi);
    const TOL: u32 = 2;
    let matches_dwm = dwm_bounds.is_some_and(|d| {
        image_w.abs_diff(d.width) <= TOL && image_h.abs_diff(d.height) <= TOL
    });
    let matches_win = image_w.abs_diff(window_rect.width) <= TOL
        && image_h.abs_diff(window_rect.height) <= TOL;
    let (bounds, origin_src, status, reliable, note) = if matches_dwm {
        let d = dwm_bounds.expect("checked");
        let n = if image_w != d.width || image_h != d.height {
            Some(format!("WGC frame ({image_w}x{image_h}) matches DWMWA_EXTENDED_FRAME_BOUNDS ({}x{}) within {TOL}px rounding tolerance.", d.width, d.height))
        } else { None };
        (RectPx { x: d.x, y: d.y, width: image_w, height: image_h }, "dwm_extended_frame_bounds", "verified", true, n)
    } else if matches_win {
        (RectPx { x: window_rect.x, y: window_rect.y, width: image_w, height: image_h }, "get_window_rect", "verified", true, None)
    } else {
        let fb = dwm_bounds.unwrap_or(window_rect);
        (
            RectPx { x: fb.x, y: fb.y, width: image_w, height: image_h },
            "unverified_size_mismatch",
            "uncertain_size_mismatch",
            false,
            Some(format!("WGC frame ({image_w}x{image_h}) differs from both DWMWA_EXTENDED_FRAME_BOUNDS ({:?}) and GetWindowRect ({}x{}) by more than {TOL}px; physical coordinate mapping is unverified.", dwm_bounds.map(|d| format!("{}x{}", d.width, d.height)), window_rect.width, window_rect.height)),
        )
    };
    let meta = WindowGeometryMeta {
        window_rect_px: window_rect.clone(),
        dwm_extended_frame_bounds_px: dwm_bounds.cloned(),
        window_dpi,
        monitor_dpi,
        dpi_awareness: awareness,
        dpi_virtualized,
        bitmap_origin_source: origin_src,
        coordinate_mapping_status: status,
        coordinate_mapping_reliable: reliable,
        coordinate_mapping_note: note,
        recommended_backend: None,
    };
    (bounds, meta)
}

pub fn ensure_verified_physical_mapping(frame: &CapturedFrame, operation: &str) -> Result<(), String> {
    if let Some(ref geom) = frame.window_geometry {
        if !geom.coordinate_mapping_reliable {
            let rec = geom.recommended_backend.map(|b| format!("; retry with capture_backend='{b}'")).unwrap_or_default();
            let detail = geom.coordinate_mapping_note.as_deref().unwrap_or("physical coordinate mapping is unverified");
            return Err(format!("physical_coordinate_mapping_unsupported ({operation}, status={}): {detail}{rec}", geom.coordinate_mapping_status));
        }
    }
    Ok(())
}

pub struct CapturedFrame {
    pub image: RawRgbImage,
    pub target_bounds_px: RectPx,
    pub dpi_x: u32,
    pub dpi_y: u32,
    pub scale_factor: f64,
    pub display_id: Option<String>,
    pub hwnd: Option<u64>,
    pub window_geometry: Option<WindowGeometryMeta>,
}

pub fn validate_get_dibits_scanlines(lines: i32, expected_height: i32) -> Result<(), String> {
    if expected_height <= 0 {
        return Err(format!(
            "invalid expected scanline height for GetDIBits: {expected_height}"
        ));
    }
    if lines <= 0 {
        return Err(format!(
            "GetDIBits failed to read back captured pixels (returned {lines}, expected {expected_height} scanlines)"
        ));
    }
    if lines != expected_height {
        return Err(format!(
            "GetDIBits partial scanline readback: got {lines} of {expected_height} scanlines"
        ));
    }
    Ok(())
}

pub fn validate_crop_within_bounds(crop: &RectPx, target_bounds: &RectPx) -> Result<(), String> {
    if crop.width == 0 || crop.height == 0 {
        return Err("crop_rect_px width and height must be positive".into());
    }
    let rel_x_i64 = (crop.x as i64) - (target_bounds.x as i64);
    let rel_y_i64 = (crop.y as i64) - (target_bounds.y as i64);
    let crop_right = (crop.x as i64)
        .checked_add(crop.width as i64)
        .ok_or_else(|| "crop_rect_px x + width overflow".to_string())?;
    let crop_bottom = (crop.y as i64)
        .checked_add(crop.height as i64)
        .ok_or_else(|| "crop_rect_px y + height overflow".to_string())?;
    let target_right = (target_bounds.x as i64)
        .checked_add(target_bounds.width as i64)
        .ok_or_else(|| "target_bounds_px x + width overflow".to_string())?;
    let target_bottom = (target_bounds.y as i64)
        .checked_add(target_bounds.height as i64)
        .ok_or_else(|| "target_bounds_px y + height overflow".to_string())?;
    if rel_x_i64 < 0 || rel_y_i64 < 0 || crop_right > target_right || crop_bottom > target_bottom {
        return Err(format!(
            "crop_rect_px ({},{} {}x{}) is outside target bounds ({},{} {}x{})",
            crop.x, crop.y, crop.width, crop.height,
            target_bounds.x, target_bounds.y, target_bounds.width, target_bounds.height
        ));
    }
    Ok(())
}

pub trait GuiBackend {
    fn backend_kind(&self) -> &'static str;
    fn list_displays(&self) -> Result<Vec<DisplayInfo>, String>;
    fn list_windows(&self) -> Result<Vec<WindowInfo>, String>;
    fn capture_display(&self, display_id: &str) -> Result<CapturedFrame, String>;
    fn capture_display_region(
        &self,
        _display_id: &str,
        _crop_rect: &RectPx,
    ) -> Result<Option<CapturedFrame>, String> {
        Ok(None)
    }
    fn capture_desktop(&self) -> Result<CapturedFrame, String>;
    fn capture_desktop_region(
        &self,
        _crop_rect: &RectPx,
    ) -> Result<Option<CapturedFrame>, String> {
        Ok(None)
    }
    fn capture_window(&self, hwnd: u64) -> Result<CapturedFrame, String>;
    fn inspect_window_text(
        &self,
        hwnd: u64,
        opts: &InspectWindowOptions,
    ) -> Result<WindowTextInspection, String>;
    fn verify_control_value(
        &self,
        hwnd: u64,
        req: &VerifyControlValueRequest,
    ) -> Result<ControlValueVerification, String>;
    fn inspect_control_state(
        &self,
        hwnd: u64,
        req: &InspectControlStateRequest,
    ) -> Result<ControlStateInspection, String>;
}

pub struct RealWindowsBackend;

#[cfg(not(windows))]
impl GuiBackend for RealWindowsBackend {
    fn backend_kind(&self) -> &'static str {
        "unsupported_non_windows"
    }

    fn list_displays(&self) -> Result<Vec<DisplayInfo>, String> {
        Err("unsupported platform: windows_gui_read requires Windows".to_string())
    }

    fn list_windows(&self) -> Result<Vec<WindowInfo>, String> {
        Err("unsupported platform: windows_gui_read requires Windows".to_string())
    }

    fn capture_display(&self, _display_id: &str) -> Result<CapturedFrame, String> {
        Err("unsupported platform: windows_gui_read requires Windows".to_string())
    }

    fn capture_desktop(&self) -> Result<CapturedFrame, String> {
        Err("unsupported platform: windows_gui_read requires Windows".to_string())
    }

    fn capture_window(&self, _hwnd: u64) -> Result<CapturedFrame, String> {
        Err("unsupported platform: windows_gui_read requires Windows".to_string())
    }

    fn inspect_window_text(
        &self,
        _hwnd: u64,
        _opts: &InspectWindowOptions,
    ) -> Result<WindowTextInspection, String> {
        Err("unsupported platform: windows_gui_read requires Windows".to_string())
    }

    fn verify_control_value(
        &self,
        _hwnd: u64,
        _req: &VerifyControlValueRequest,
    ) -> Result<ControlValueVerification, String> {
        Err("unsupported platform: windows_gui_read requires Windows".to_string())
    }

    fn inspect_control_state(
        &self,
        _hwnd: u64,
        _req: &InspectControlStateRequest,
    ) -> Result<ControlStateInspection, String> {
        Err("unsupported platform: windows_gui_read requires Windows".to_string())
    }
}

#[cfg(windows)]
#[allow(clippy::upper_case_acronyms)]
mod win_impl {
    use super::*;
    use std::ffi::{c_char, c_void};
    use std::ptr;

    type BOOL = i32;
    type DWORD = u32;
    type UINT = u32;
    type LONG = i32;
    type WORD = u16;
    type HWND = *mut c_void;
    type HDC = *mut c_void;
    type HMONITOR = *mut c_void;
    type HBITMAP = *mut c_void;
    type HGDIOBJ = *mut c_void;
    type HMODULE = *mut c_void;
    type LPARAM = isize;

    const MONITORINFOF_PRIMARY: DWORD = 1;
    const MONITOR_DEFAULTTONEAREST: DWORD = 2;
    const SRCCOPY: DWORD = 0x00CC_0020;
    const CAPTUREBLT: DWORD = 0x4000_0000;
    const BI_RGB: DWORD = 0;
    const DIB_RGB_COLORS: UINT = 0;
    const PW_RENDERFULLCONTENT: UINT = 0x0000_0002;
    const MDT_EFFECTIVE_DPI: i32 = 0;
    const SM_XVIRTUALSCREEN: i32 = 76;
    const SM_YVIRTUALSCREEN: i32 = 77;
    const SM_CXVIRTUALSCREEN: i32 = 78;
    const SM_CYVIRTUALSCREEN: i32 = 79;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct RECT {
        left: LONG,
        top: LONG,
        right: LONG,
        bottom: LONG,
    }

    #[repr(C)]
    struct MONITORINFOEXW {
        cb_size: DWORD,
        rc_monitor: RECT,
        rc_work: RECT,
        dw_flags: DWORD,
        sz_device: [u16; 32],
    }

    #[repr(C)]
    struct BITMAPINFOHEADER {
        bi_size: DWORD,
        bi_width: LONG,
        bi_height: LONG,
        bi_planes: WORD,
        bi_bit_count: WORD,
        bi_compression: DWORD,
        bi_size_image: DWORD,
        bi_x_pels_per_meter: LONG,
        bi_y_pels_per_meter: LONG,
        bi_clr_used: DWORD,
        bi_clr_important: DWORD,
    }

    #[repr(C)]
    struct BITMAPINFO {
        bmi_header: BITMAPINFOHEADER,
        bmi_colors: [DWORD; 1],
    }

    #[link(name = "user32")]
    extern "system" {
        fn EnumDisplayMonitors(
            hdc: HDC,
            lprc_clip: *const RECT,
            lpfn_enum: unsafe extern "system" fn(HMONITOR, HDC, *mut RECT, LPARAM) -> BOOL,
            dw_data: LPARAM,
        ) -> BOOL;
        fn GetMonitorInfoW(hmonitor: HMONITOR, lpmi: *mut MONITORINFOEXW) -> BOOL;
        fn MonitorFromWindow(hwnd: HWND, dw_flags: DWORD) -> HMONITOR;
        fn EnumWindows(
            lp_enum_func: unsafe extern "system" fn(HWND, LPARAM) -> BOOL,
            lparam: LPARAM,
        ) -> BOOL;
        fn IsWindow(hwnd: HWND) -> BOOL;
        fn IsWindowVisible(hwnd: HWND) -> BOOL;
        fn IsIconic(hwnd: HWND) -> BOOL;
        fn GetWindowRect(hwnd: HWND, lp_rect: *mut RECT) -> BOOL;
        fn GetWindowTextW(hwnd: HWND, lp_string: *mut u16, n_max_count: i32) -> i32;
        fn GetClassNameW(hwnd: HWND, lp_class_name: *mut u16, n_max_count: i32) -> i32;
        fn GetWindowThreadProcessId(hwnd: HWND, lpdw_process_id: *mut DWORD) -> DWORD;
        fn GetDC(hwnd: HWND) -> HDC;
        fn ReleaseDC(hwnd: HWND, hdc: HDC) -> i32;
        fn PrintWindow(hwnd: HWND, hdc_blt: HDC, n_flags: UINT) -> BOOL;
        fn GetSystemMetrics(n_index: i32) -> i32;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn CreateCompatibleDC(hdc: HDC) -> HDC;
        fn DeleteDC(hdc: HDC) -> BOOL;
        fn CreateCompatibleBitmap(hdc: HDC, cx: i32, cy: i32) -> HBITMAP;
        fn SelectObject(hdc: HDC, h: HGDIOBJ) -> HGDIOBJ;
        fn DeleteObject(ho: HGDIOBJ) -> BOOL;
        fn BitBlt(
            hdc: HDC,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            hdc_src: HDC,
            x1: i32,
            y1: i32,
            rop: DWORD,
        ) -> BOOL;
        fn CreateDIBSection(
            hdc: HDC,
            pbmi: *const BITMAPINFO,
            usage: UINT,
            ppv_bits: *mut *mut c_void,
            h_section: *mut c_void,
            offset: DWORD,
        ) -> HBITMAP;
        fn GdiFlush() -> BOOL;
        fn GetDIBits(
            hdc: HDC,
            hbm: HBITMAP,
            start: UINT,
            c_lines: UINT,
            lpv_bits: *mut c_void,
            lpbmi: *mut BITMAPINFO,
            usage: UINT,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryA(lp_lib_file_name: *const c_char) -> HMODULE;
        fn GetProcAddress(hmodule: HMODULE, lp_proc_name: *const c_char) -> *const c_void;
    }

    fn utf16_to_string(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }

    fn short_display_id(name: &str) -> String {
        name.trim_start_matches(r"\\.\").to_string()
    }

    fn set_per_monitor_dpi_aware() {
        // Best-effort Per-Monitor V2 DPI awareness so rects are physical pixels.
        unsafe {
            let user32 = LoadLibraryA(c"user32.dll".as_ptr());
            if !user32.is_null() {
                let proc = GetProcAddress(user32, c"SetProcessDpiAwarenessContext".as_ptr());
                if !proc.is_null() {
                    type FnSetDpi = unsafe extern "system" fn(isize) -> BOOL;
                    let f: FnSetDpi = std::mem::transmute(proc);
                    // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4
                    let _ = f(-4);
                }
            }
        }
    }

    fn monitor_dpi(hmon: HMONITOR) -> (u32, u32) {
        unsafe {
            let shcore = LoadLibraryA(c"shcore.dll".as_ptr());
            if !shcore.is_null() {
                let proc = GetProcAddress(shcore, c"GetDpiForMonitor".as_ptr());
                if !proc.is_null() {
                    type FnGetDpi =
                        unsafe extern "system" fn(HMONITOR, i32, *mut UINT, *mut UINT) -> i32;
                    let f: FnGetDpi = std::mem::transmute(proc);
                    let mut dx = 96u32;
                    let mut dy = 96u32;
                    if f(hmon, MDT_EFFECTIVE_DPI, &mut dx, &mut dy) == 0 && dx > 0 && dy > 0 {
                        return (dx, dy);
                    }
                }
            }
        }
        (96, 96)
    }

    const DWMWA_EXTENDED_FRAME_BOUNDS: DWORD = 9;

    fn window_dpi(hwnd: HWND) -> u32 {
        unsafe {
            let user32 = LoadLibraryA(c"user32.dll".as_ptr());
            if !user32.is_null() {
                let proc = GetProcAddress(user32, c"GetDpiForWindow".as_ptr());
                if !proc.is_null() {
                    type FnWinDpi = unsafe extern "system" fn(HWND) -> UINT;
                    let f: FnWinDpi = std::mem::transmute(proc);
                    let dpi = f(hwnd);
                    if dpi > 0 {
                        return dpi;
                    }
                }
            }
        }
        96
    }

    fn window_dpi_awareness(hwnd: HWND) -> WindowDpiAwareness {
        unsafe {
            let user32 = LoadLibraryA(c"user32.dll".as_ptr());
            if !user32.is_null() {
                let p_ctx = GetProcAddress(user32, c"GetWindowDpiAwarenessContext".as_ptr());
                let p_aware =
                    GetProcAddress(user32, c"GetAwarenessFromDpiAwarenessContext".as_ptr());
                if !p_ctx.is_null() && !p_aware.is_null() {
                    type FnGetCtx = unsafe extern "system" fn(HWND) -> isize;
                    type FnGetAware = unsafe extern "system" fn(isize) -> i32;
                    let f_ctx: FnGetCtx = std::mem::transmute(p_ctx);
                    let f_aware: FnGetAware = std::mem::transmute(p_aware);
                    let ctx = f_ctx(hwnd);
                    if ctx != 0 {
                        return match f_aware(ctx) {
                            0 => WindowDpiAwareness::Unaware,
                            1 => WindowDpiAwareness::SystemAware,
                            2 => WindowDpiAwareness::PerMonitorAware,
                            _ => WindowDpiAwareness::Unknown,
                        };
                    }
                }
            }
        }
        WindowDpiAwareness::Unknown
    }

    fn dwm_extended_frame_bounds(hwnd: HWND) -> Option<RectPx> {
        unsafe {
            let dwmapi = LoadLibraryA(c"dwmapi.dll".as_ptr());
            if !dwmapi.is_null() {
                let proc = GetProcAddress(dwmapi, c"DwmGetWindowAttribute".as_ptr());
                if !proc.is_null() {
                    type FnDwmGetAttr =
                        unsafe extern "system" fn(HWND, DWORD, *mut c_void, DWORD) -> i32;
                    let f: FnDwmGetAttr = std::mem::transmute(proc);
                    let mut rect = RECT::default();
                    let hr = f(
                        hwnd,
                        DWMWA_EXTENDED_FRAME_BOUNDS,
                        (&mut rect as *mut RECT).cast::<c_void>(),
                        std::mem::size_of::<RECT>() as DWORD,
                    );
                    if hr == 0 {
                        let w = rect.right.checked_sub(rect.left)?;
                        let h = rect.bottom.checked_sub(rect.top)?;
                        if w > 0 && h > 0 {
                            return Some(RectPx {
                                x: rect.left,
                                y: rect.top,
                                width: w as u32,
                                height: h as u32,
                            });
                        }
                    }
                }
            }
        }
        None
    }

    #[cfg(feature = "gpu-capture")]
    pub(crate) fn query_window_geometry_inputs_impl(
        hwnd_val: u64,
    ) -> Result<(RectPx, Option<RectPx>, u32, u32, WindowDpiAwareness), String> {
        set_per_monitor_dpi_aware();
        let hwnd = hwnd_val as usize as HWND;
        if hwnd.is_null() || unsafe { IsWindow(hwnd) == 0 } {
            return Err(format!("unknown or inaccessible window hwnd: {hwnd_val}"));
        }
        let mut rect = RECT::default();
        if unsafe { GetWindowRect(hwnd, &mut rect) == 0 } {
            return Err(format!("GetWindowRect failed for hwnd {hwnd_val}"));
        }
        let w_i32 = rect
            .right
            .checked_sub(rect.left)
            .ok_or_else(|| format!("window hwnd {hwnd_val} has invalid horizontal bounds"))?;
        let h_i32 = rect
            .bottom
            .checked_sub(rect.top)
            .ok_or_else(|| format!("window hwnd {hwnd_val} has invalid vertical bounds"))?;
        if w_i32 <= 0 || h_i32 <= 0 {
            return Err(format!(
                "window hwnd {hwnd_val} has non-positive dimensions ({w_i32}x{h_i32})"
            ));
        }
        let win_rect = RectPx {
            x: rect.left,
            y: rect.top,
            width: w_i32 as u32,
            height: h_i32 as u32,
        };
        let dwm_rect = dwm_extended_frame_bounds(hwnd);
        let win_dpi = window_dpi(hwnd);
        let hmon = unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) };
        let mon_dpi = if hmon.is_null() {
            win_dpi
        } else {
            monitor_dpi(hmon).0
        };
        let awareness = window_dpi_awareness(hwnd);
        Ok((win_rect, dwm_rect, win_dpi, mon_dpi, awareness))
    }

    pub(crate) fn query_window_dwm_bounds_impl(hwnd_val: u64) -> Option<RectPx> {
        set_per_monitor_dpi_aware();
        let hwnd = hwnd_val as usize as HWND;
        if hwnd.is_null() || unsafe { IsWindow(hwnd) == 0 } {
            return None;
        }
        dwm_extended_frame_bounds(hwnd)
    }

    unsafe extern "system" fn enum_monitor_cb(
        hmon: HMONITOR,
        _hdc: HDC,
        _rc: *mut RECT,
        data: LPARAM,
    ) -> BOOL {
        let out = &mut *(data as *mut Vec<DisplayInfo>);
        let mut mi = MONITORINFOEXW {
            cb_size: std::mem::size_of::<MONITORINFOEXW>() as DWORD,
            rc_monitor: RECT::default(),
            rc_work: RECT::default(),
            dw_flags: 0,
            sz_device: [0u16; 32],
        };
        if GetMonitorInfoW(hmon, &mut mi) != 0 {
            let name = utf16_to_string(&mi.sz_device);
            let id = short_display_id(&name);
            let width = (mi.rc_monitor.right - mi.rc_monitor.left).max(0) as u32;
            let height = (mi.rc_monitor.bottom - mi.rc_monitor.top).max(0) as u32;
            let (dpi_x, dpi_y) = monitor_dpi(hmon);
            out.push(DisplayInfo {
                id,
                name,
                is_primary: (mi.dw_flags & MONITORINFOF_PRIMARY) != 0,
                bounds_px: RectPx {
                    x: mi.rc_monitor.left,
                    y: mi.rc_monitor.top,
                    width,
                    height,
                },
                dpi_x,
                dpi_y,
                scale_factor: (dpi_x as f64 / 96.0 * 100.0).round() / 100.0,
            });
        }
        1
    }

    fn monitor_display_id(hmon: HMONITOR) -> Option<String> {
        if hmon.is_null() {
            return None;
        }
        unsafe {
            let mut mi = MONITORINFOEXW {
                cb_size: std::mem::size_of::<MONITORINFOEXW>() as DWORD,
                rc_monitor: RECT::default(),
                rc_work: RECT::default(),
                dw_flags: 0,
                sz_device: [0u16; 32],
            };
            if GetMonitorInfoW(hmon, &mut mi) != 0 {
                let name = utf16_to_string(&mi.sz_device);
                return Some(short_display_id(&name));
            }
        }
        None
    }

    unsafe extern "system" fn enum_window_cb(hwnd: HWND, data: LPARAM) -> BOOL {
        let out = &mut *(data as *mut Vec<WindowInfo>);
        if IsWindowVisible(hwnd) == 0 {
            return 1;
        }
        let mut title_buf = [0u16; 256];
        let tlen = GetWindowTextW(hwnd, title_buf.as_mut_ptr(), title_buf.len() as i32);
        let title = if tlen > 0 {
            String::from_utf16_lossy(&title_buf[..tlen as usize])
        } else {
            String::new()
        };
        if title.trim().is_empty() {
            return 1;
        }
        let mut cls_buf = [0u16; 128];
        let clen = GetClassNameW(hwnd, cls_buf.as_mut_ptr(), cls_buf.len() as i32);
        let class_name = if clen > 0 {
            String::from_utf16_lossy(&cls_buf[..clen as usize])
        } else {
            String::new()
        };
        let mut rect = RECT::default();
        if GetWindowRect(hwnd, &mut rect) == 0 {
            return 1;
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, &mut pid);
        let is_minimized = IsIconic(hwnd) != 0;
        let dpi = window_dpi(hwnd);
        let hmon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
        out.push(WindowInfo {
            hwnd: hwnd as usize as u64,
            title,
            class_name,
            pid,
            display_id: monitor_display_id(hmon),
            bounds_px: RectPx {
                x: rect.left,
                y: rect.top,
                width: (rect.right - rect.left).max(0) as u32,
                height: (rect.bottom - rect.top).max(0) as u32,
            },
            dpi,
            scale_factor: (dpi as f64 / 96.0 * 100.0).round() / 100.0,
            is_minimized,
            is_visible: true,
        });
        1
    }

    const HGDI_ERROR_PTR: *mut c_void = (-1isize) as *mut c_void;

    fn is_gdi_select_error(obj: *mut c_void) -> bool {
        obj.is_null() || obj == HGDI_ERROR_PTR
    }

    struct ScreenDcGuard(HDC);
    impl Drop for ScreenDcGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    ReleaseDC(ptr::null_mut(), self.0);
                }
            }
        }
    }

    struct MemDcGuard(HDC);
    impl Drop for MemDcGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    DeleteDC(self.0);
                }
            }
        }
    }

    struct BitmapGuard(HBITMAP);
    impl Drop for BitmapGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    DeleteObject(self.0);
                }
            }
        }
    }

    struct SelectedBitmapGuard {
        mem_dc: HDC,
        old_obj: *mut c_void,
        restored: bool,
    }

    impl SelectedBitmapGuard {
        fn restore(&mut self) -> Result<(), String> {
            if self.restored {
                return Ok(());
            }
            let res = unsafe { SelectObject(self.mem_dc, self.old_obj) };
            self.restored = true;
            if is_gdi_select_error(res) {
                return Err(
                    "SelectObject failed while deselecting bitmap before GetDIBits".to_string(),
                );
            }
            Ok(())
        }
    }

    impl Drop for SelectedBitmapGuard {
        fn drop(&mut self) {
            if !self.restored && !self.mem_dc.is_null() && !is_gdi_select_error(self.old_obj) {
                unsafe {
                    SelectObject(self.mem_dc, self.old_obj);
                }
                self.restored = true;
            }
        }
    }

    fn capture_rect_gdi(src_hwnd: Option<HWND>, rect: &RectPx) -> Result<RawRgbImage, String> {
        let (_pixel_count, bgra_bytes, rgb_bytes) = validate_capture_bounds(rect)?;
        let width_i32 = i32::try_from(rect.width)
            .map_err(|_| "capture target width overflows i32".to_string())?;
        let height_i32 = i32::try_from(rect.height)
            .map_err(|_| "capture target height overflows i32".to_string())?;
        unsafe {
            let screen_dc_raw = GetDC(ptr::null_mut());
            if screen_dc_raw.is_null() {
                return Err("GetDC(NULL) failed".to_string());
            }
            let screen_dc = ScreenDcGuard(screen_dc_raw);

            let mem_dc_raw = CreateCompatibleDC(screen_dc.0);
            if mem_dc_raw.is_null() {
                return Err("CreateCompatibleDC failed".to_string());
            }
            let mem_dc = MemDcGuard(mem_dc_raw);

            let bmp_raw = CreateCompatibleBitmap(screen_dc.0, width_i32, height_i32);
            if bmp_raw.is_null() {
                return Err("CreateCompatibleBitmap failed".to_string());
            }
            let bmp = BitmapGuard(bmp_raw);

            let old_obj = SelectObject(mem_dc.0, bmp.0);
            if is_gdi_select_error(old_obj) {
                return Err("SelectObject failed when selecting capture bitmap".to_string());
            }
            let mut selected = SelectedBitmapGuard {
                mem_dc: mem_dc.0,
                old_obj,
                restored: false,
            };

            let ok = if let Some(hwnd) = src_hwnd {
                // Fail closed on window-specific capture: never fall back to desktop
                // BitBlt over the window rect, which could silently capture unrelated
                // occluding windows or desktop content.
                PrintWindow(hwnd, mem_dc.0, PW_RENDERFULLCONTENT) != 0
            } else {
                BitBlt(
                    mem_dc.0,
                    0,
                    0,
                    width_i32,
                    height_i32,
                    screen_dc.0,
                    rect.x,
                    rect.y,
                    SRCCOPY | CAPTUREBLT,
                ) != 0
            };

            if !ok {
                return if src_hwnd.is_some() {
                    Err(
                        "window capture failed (PrintWindow returned false; desktop fallback is disabled to prevent capturing occluding windows)"
                            .to_string(),
                    )
                } else {
                    Err("display capture failed (BitBlt returned false)".to_string())
                };
            }

            // Microsoft GetDIBits contract: the bitmap identified by hbmp MUST NOT
            // be selected into a device context when GetDIBits is called.
            selected.restore()?;

            let mut bmi = BITMAPINFO {
                bmi_header: BITMAPINFOHEADER {
                    bi_size: std::mem::size_of::<BITMAPINFOHEADER>() as DWORD,
                    bi_width: width_i32 as LONG,
                    bi_height: -(height_i32 as LONG), // top-down DIB
                    bi_planes: 1,
                    bi_bit_count: 32,
                    bi_compression: BI_RGB,
                    bi_size_image: 0,
                    bi_x_pels_per_meter: 0,
                    bi_y_pels_per_meter: 0,
                    bi_clr_used: 0,
                    bi_clr_important: 0,
                },
                bmi_colors: [0],
            };
            let mut bgra = vec![0u8; bgra_bytes];
            let lines = GetDIBits(
                mem_dc.0,
                bmp.0,
                0,
                rect.height,
                bgra.as_mut_ptr() as *mut c_void,
                &mut bmi,
                DIB_RGB_COLORS,
            );
            validate_get_dibits_scanlines(lines, height_i32)?;

            let mut rgb = Vec::with_capacity(rgb_bytes);
            for px in bgra.as_chunks::<4>().0 {
                rgb.push(px[2]); // R
                rgb.push(px[1]); // G
                rgb.push(px[0]); // B
            }
            Ok(RawRgbImage {
                width: rect.width,
                height: rect.height,
                rgb,
            })
        }
    }

    impl GuiBackend for RealWindowsBackend {
        fn backend_kind(&self) -> &'static str {
            "windows_win32_gdi"
        }

        fn list_displays(&self) -> Result<Vec<DisplayInfo>, String> {
            set_per_monitor_dpi_aware();
            let mut displays = Vec::new();
            let ok = unsafe {
                EnumDisplayMonitors(
                    ptr::null_mut(),
                    ptr::null(),
                    enum_monitor_cb,
                    (&mut displays as *mut Vec<DisplayInfo>) as LPARAM,
                )
            };
            if ok == 0 {
                return Err("EnumDisplayMonitors failed".to_string());
            }
            Ok(displays)
        }

        fn list_windows(&self) -> Result<Vec<WindowInfo>, String> {
            set_per_monitor_dpi_aware();
            let mut windows = Vec::new();
            let ok = unsafe {
                EnumWindows(
                    enum_window_cb,
                    (&mut windows as *mut Vec<WindowInfo>) as LPARAM,
                )
            };
            if ok == 0 {
                return Err("EnumWindows failed".to_string());
            }
            Ok(windows)
        }

        fn capture_display(&self, display_id: &str) -> Result<CapturedFrame, String> {
            let displays = self.list_displays()?;
            let Some(d) = displays.into_iter().find(|d| d.id == display_id) else {
                return Err(format!("unknown display_id: {display_id}"));
            };
            let image = capture_rect_gdi(None, &d.bounds_px)?;
            Ok(CapturedFrame {
                image,
                target_bounds_px: d.bounds_px,
                dpi_x: d.dpi_x,
                dpi_y: d.dpi_y,
                scale_factor: d.scale_factor,
                display_id: Some(d.id),
                hwnd: None,
                window_geometry: None,
            })
        }

        fn capture_display_region(
            &self,
            display_id: &str,
            crop_rect: &RectPx,
        ) -> Result<Option<CapturedFrame>, String> {
            let displays = self.list_displays()?;
            let Some(d) = displays.into_iter().find(|d| d.id == display_id) else {
                return Err(format!("unknown display_id: {display_id}"));
            };
            validate_crop_within_bounds(crop_rect, &d.bounds_px)?;
            let image = capture_rect_gdi(None, crop_rect)?;
            Ok(Some(CapturedFrame {
                image,
                target_bounds_px: d.bounds_px,
                dpi_x: d.dpi_x,
                dpi_y: d.dpi_y,
                scale_factor: d.scale_factor,
                display_id: Some(d.id),
                hwnd: None,
                window_geometry: None,
            }))
        }

        fn capture_desktop(&self) -> Result<CapturedFrame, String> {
            set_per_monitor_dpi_aware();
            let x = unsafe { GetSystemMetrics(SM_XVIRTUALSCREEN) };
            let y = unsafe { GetSystemMetrics(SM_YVIRTUALSCREEN) };
            let w = unsafe { GetSystemMetrics(SM_CXVIRTUALSCREEN) };
            let h = unsafe { GetSystemMetrics(SM_CYVIRTUALSCREEN) };
            if w <= 0 || h <= 0 {
                return Err(format!(
                    "virtual desktop has non-positive dimensions ({w}x{h})"
                ));
            }
            let bounds_px = RectPx {
                x,
                y,
                width: w as u32,
                height: h as u32,
            };
            let image = capture_rect_gdi(None, &bounds_px)?;
            let displays = self.list_displays().unwrap_or_default();
            let (dpi_x, dpi_y, scale_factor) = displays
                .iter()
                .find(|d| d.is_primary)
                .or_else(|| displays.first())
                .map(|d| (d.dpi_x, d.dpi_y, d.scale_factor))
                .unwrap_or((96, 96, 1.0));
            Ok(CapturedFrame {
                image,
                target_bounds_px: bounds_px,
                dpi_x,
                dpi_y,
                scale_factor,
                display_id: None,
                hwnd: None,
                window_geometry: None,
            })
        }

        fn capture_desktop_region(
            &self,
            crop_rect: &RectPx,
        ) -> Result<Option<CapturedFrame>, String> {
            set_per_monitor_dpi_aware();
            let x = unsafe { GetSystemMetrics(SM_XVIRTUALSCREEN) };
            let y = unsafe { GetSystemMetrics(SM_YVIRTUALSCREEN) };
            let w = unsafe { GetSystemMetrics(SM_CXVIRTUALSCREEN) };
            let h = unsafe { GetSystemMetrics(SM_CYVIRTUALSCREEN) };
            if w <= 0 || h <= 0 {
                return Err(format!(
                    "virtual desktop has non-positive dimensions ({w}x{h})"
                ));
            }
            let bounds_px = RectPx {
                x,
                y,
                width: w as u32,
                height: h as u32,
            };
            validate_crop_within_bounds(crop_rect, &bounds_px)?;
            let image = capture_rect_gdi(None, crop_rect)?;
            let displays = self.list_displays().unwrap_or_default();
            let (dpi_x, dpi_y, scale_factor) = displays
                .iter()
                .find(|d| d.is_primary)
                .or_else(|| displays.first())
                .map(|d| (d.dpi_x, d.dpi_y, d.scale_factor))
                .unwrap_or((96, 96, 1.0));
            Ok(Some(CapturedFrame {
                image,
                target_bounds_px: bounds_px,
                dpi_x,
                dpi_y,
                scale_factor,
                display_id: None,
                hwnd: None,
                window_geometry: None,
            }))
        }

        fn capture_window(&self, hwnd_val: u64) -> Result<CapturedFrame, String> {
            set_per_monitor_dpi_aware();
            let hwnd = hwnd_val as usize as HWND;
            if hwnd.is_null() || unsafe { IsWindow(hwnd) == 0 } {
                return Err(format!("unknown or inaccessible window hwnd: {hwnd_val}"));
            }
            if unsafe { IsWindowVisible(hwnd) == 0 } {
                return Err(format!(
                    "window hwnd {hwnd_val} is hidden and cannot be captured"
                ));
            }
            if unsafe { IsIconic(hwnd) != 0 } {
                return Err(format!(
                    "window hwnd {hwnd_val} is minimized and cannot be captured"
                ));
            }
            let mut rect = RECT::default();
            if unsafe { GetWindowRect(hwnd, &mut rect) == 0 } {
                return Err(format!("GetWindowRect failed for hwnd {hwnd_val}"));
            }
            let w_i32 = rect
                .right
                .checked_sub(rect.left)
                .ok_or_else(|| format!("window hwnd {hwnd_val} has invalid horizontal bounds"))?;
            let h_i32 = rect
                .bottom
                .checked_sub(rect.top)
                .ok_or_else(|| format!("window hwnd {hwnd_val} has invalid vertical bounds"))?;
            if w_i32 <= 0 || h_i32 <= 0 {
                return Err(format!(
                    "window hwnd {hwnd_val} has non-positive dimensions ({w_i32}x{h_i32})"
                ));
            }
            let bounds_px = RectPx {
                x: rect.left,
                y: rect.top,
                width: w_i32 as u32,
                height: h_i32 as u32,
            };
            let image = capture_rect_gdi(Some(hwnd), &bounds_px)?;
            let dpi = window_dpi(hwnd);
            let hmon = unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) };
            let mon_dpi = if hmon.is_null() { dpi } else { monitor_dpi(hmon).0 };
            let dwm_rect = dwm_extended_frame_bounds(hwnd);
            let awareness = window_dpi_awareness(hwnd);
            let (target_bounds_px, geom_meta) = resolve_gdi_window_geometry(
                &bounds_px,
                dwm_rect.as_ref(),
                image.width,
                image.height,
                dpi,
                mon_dpi,
                awareness,
            );
            Ok(CapturedFrame {
                image,
                target_bounds_px,
                dpi_x: dpi,
                dpi_y: dpi,
                scale_factor: (dpi as f64 / 96.0 * 100.0).round() / 100.0,
                display_id: monitor_display_id(hmon),
                hwnd: Some(hwnd_val),
                window_geometry: Some(geom_meta),
            })
        }

        fn inspect_window_text(
            &self,
            hwnd_val: u64,
            opts: &InspectWindowOptions,
        ) -> Result<WindowTextInspection, String> {
            set_per_monitor_dpi_aware();
            let hwnd = hwnd_val as usize as HWND;
            if hwnd.is_null() || unsafe { IsWindow(hwnd) == 0 } {
                return Err(format!("unknown or inaccessible window hwnd: {hwnd_val}"));
            }
            if unsafe { IsWindowVisible(hwnd) == 0 } {
                return Err(format!(
                    "window hwnd {hwnd_val} is hidden and cannot be inspected"
                ));
            }
            if unsafe { IsIconic(hwnd) != 0 } {
                return Err(format!(
                    "window hwnd {hwnd_val} is minimized and cannot be inspected"
                ));
            }
            let mut pid: DWORD = 0;
            unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
            if let Some(expected_pid) = opts.expected_pid {
                if pid != expected_pid {
                    return Err(format!(
                        "window hwnd {hwnd_val} pid mismatch: expected {expected_pid}, actual {pid}"
                    ));
                }
            }
            let mut rect = RECT::default();
            if unsafe { GetWindowRect(hwnd, &mut rect) == 0 } {
                return Err(format!("GetWindowRect failed for hwnd {hwnd_val}"));
            }
            let w_i32 = rect
                .right
                .checked_sub(rect.left)
                .ok_or_else(|| format!("window hwnd {hwnd_val} has invalid horizontal bounds"))?;
            let h_i32 = rect
                .bottom
                .checked_sub(rect.top)
                .ok_or_else(|| format!("window hwnd {hwnd_val} has invalid vertical bounds"))?;
            if w_i32 <= 0 || h_i32 <= 0 {
                return Err(format!(
                    "window hwnd {hwnd_val} has non-positive dimensions ({w_i32}x{h_i32})"
                ));
            }
            let mut title_buf = [0u16; 512];
            let title_len = unsafe { GetWindowTextW(hwnd, title_buf.as_mut_ptr(), title_buf.len() as i32) };
            let title = if title_len > 0 {
                utf16_to_string(&title_buf[..title_len as usize])
            } else {
                String::new()
            };
            let mut class_buf = [0u16; 256];
            let class_len = unsafe { GetClassNameW(hwnd, class_buf.as_mut_ptr(), class_buf.len() as i32) };
            let class_name = if class_len > 0 {
                utf16_to_string(&class_buf[..class_len as usize])
            } else {
                String::new()
            };
            let dpi = window_dpi(hwnd);
            let hmon = unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) };
            let window = WindowInfo {
                hwnd: hwnd_val,
                title,
                class_name,
                pid,
                display_id: monitor_display_id(hmon),
                bounds_px: RectPx {
                    x: rect.left,
                    y: rect.top,
                    width: w_i32 as u32,
                    height: h_i32 as u32,
                },
                dpi,
                scale_factor: (dpi as f64 / 96.0 * 100.0).round() / 100.0,
                is_minimized: false,
                is_visible: true,
            };
            crate::uia::inspect_window_uia(window, opts)
        }

        fn verify_control_value(
            &self,
            hwnd_val: u64,
            req: &VerifyControlValueRequest,
        ) -> Result<ControlValueVerification, String> {
            let window = resolve_verified_window_info(hwnd_val, req.expected_pid)?;
            crate::uia::verify_control_value_uia(window, req)
        }

        fn inspect_control_state(
            &self,
            hwnd_val: u64,
            req: &InspectControlStateRequest,
        ) -> Result<ControlStateInspection, String> {
            let window = resolve_verified_window_info(hwnd_val, req.expected_pid)?;
            crate::uia::inspect_control_state_uia(window, req)
        }
    }

    fn resolve_verified_window_info(hwnd_val: u64, expected_pid: u32) -> Result<WindowInfo, String> {
            set_per_monitor_dpi_aware();
            let hwnd = hwnd_val as usize as HWND;
            if unsafe { IsWindow(hwnd) == 0 } {
                return Err(format!("window hwnd {hwnd_val} does not exist"));
            }
            if unsafe { IsWindowVisible(hwnd) == 0 } {
                return Err(format!("window hwnd {hwnd_val} is not visible"));
            }
            if unsafe { IsIconic(hwnd) != 0 } {
                return Err(format!("window hwnd {hwnd_val} is minimized"));
            }
            let mut pid: DWORD = 0;
            unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
            if pid != expected_pid {
                return Err(format!(
                    "window hwnd {hwnd_val} pid mismatch: expected {expected_pid}, actual {pid}"
                ));
            }
            let mut rect = RECT::default();
            if unsafe { GetWindowRect(hwnd, &mut rect) == 0 } {
                return Err(format!("GetWindowRect failed for hwnd {hwnd_val}"));
            }
            let w_i32 = rect
                .right
                .checked_sub(rect.left)
                .ok_or_else(|| format!("window hwnd {hwnd_val} has invalid horizontal bounds"))?;
            let h_i32 = rect
                .bottom
                .checked_sub(rect.top)
                .ok_or_else(|| format!("window hwnd {hwnd_val} has invalid vertical bounds"))?;
            if w_i32 <= 0 || h_i32 <= 0 {
                return Err(format!(
                    "window hwnd {hwnd_val} has non-positive dimensions ({w_i32}x{h_i32})"
                ));
            }
            let mut title_buf = [0u16; 512];
            let title_len = unsafe { GetWindowTextW(hwnd, title_buf.as_mut_ptr(), title_buf.len() as i32) };
            let title = if title_len > 0 { utf16_to_string(&title_buf[..title_len as usize]) } else { String::new() };
            let mut class_buf = [0u16; 256];
            let class_len = unsafe { GetClassNameW(hwnd, class_buf.as_mut_ptr(), class_buf.len() as i32) };
            let class_name = if class_len > 0 { utf16_to_string(&class_buf[..class_len as usize]) } else { String::new() };
            let dpi = window_dpi(hwnd);
            let hmon = unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) };
            let window = WindowInfo {
                hwnd: hwnd_val,
                title,
                class_name,
                pid,
                display_id: monitor_display_id(hmon),
                bounds_px: RectPx {
                    x: rect.left,
                    y: rect.top,
                    width: w_i32 as u32,
                    height: h_i32 as u32,
                },
                dpi,
                scale_factor: (dpi as f64 / 96.0 * 100.0).round() / 100.0,
                is_minimized: false,
                is_visible: true,
            };
            Ok(window)
    }

    pub(crate) fn capture_rect_gdi_dib_section(
        src_hwnd: Option<HWND>,
        rect: &RectPx,
    ) -> Result<(RawRgbImage, crate::gpu_capture::CaptureBackendMeta), String> {
        let (_pixel_count, bgra_bytes, _rgb_bytes) = validate_capture_bounds(rect)?;
        let width_i32 = i32::try_from(rect.width)
            .map_err(|_| "capture target width overflows i32".to_string())?;
        let height_i32 = i32::try_from(rect.height)
            .map_err(|_| "capture target height overflows i32".to_string())?;
        let t_init = std::time::Instant::now();
        unsafe {
            let screen_dc_raw = GetDC(ptr::null_mut());
            if screen_dc_raw.is_null() {
                return Err("GetDC(NULL) failed".to_string());
            }
            let screen_dc = ScreenDcGuard(screen_dc_raw);

            let mem_dc_raw = CreateCompatibleDC(screen_dc.0);
            if mem_dc_raw.is_null() {
                return Err("CreateCompatibleDC failed".to_string());
            }
            let mem_dc = MemDcGuard(mem_dc_raw);

            let bmi = BITMAPINFO {
                bmi_header: BITMAPINFOHEADER {
                    bi_size: std::mem::size_of::<BITMAPINFOHEADER>() as DWORD,
                    bi_width: width_i32 as LONG,
                    bi_height: -(height_i32 as LONG), // top-down DIB
                    bi_planes: 1,
                    bi_bit_count: 32,
                    bi_compression: BI_RGB,
                    bi_size_image: 0,
                    bi_x_pels_per_meter: 0,
                    bi_y_pels_per_meter: 0,
                    bi_clr_used: 0,
                    bi_clr_important: 0,
                },
                bmi_colors: [0],
            };
            let mut bits_ptr: *mut c_void = ptr::null_mut();
            let bmp_raw = CreateDIBSection(
                mem_dc.0,
                &bmi,
                DIB_RGB_COLORS,
                &mut bits_ptr,
                ptr::null_mut(),
                0,
            );
            if bmp_raw.is_null() || bits_ptr.is_null() {
                return Err("CreateDIBSection failed".to_string());
            }
            let bmp = BitmapGuard(bmp_raw);

            let old_obj = SelectObject(mem_dc.0, bmp.0);
            if is_gdi_select_error(old_obj) {
                return Err("SelectObject failed when selecting DIBSection bitmap".to_string());
            }
            let mut selected = SelectedBitmapGuard {
                mem_dc: mem_dc.0,
                old_obj,
                restored: false,
            };
            let init_ms = t_init.elapsed().as_millis() as u64;

            let t_acq = std::time::Instant::now();
            let ok = if let Some(hwnd) = src_hwnd {
                // Fail closed on window-specific capture: never fall back to desktop BitBlt.
                PrintWindow(hwnd, mem_dc.0, PW_RENDERFULLCONTENT) != 0
            } else {
                BitBlt(
                    mem_dc.0,
                    0,
                    0,
                    width_i32,
                    height_i32,
                    screen_dc.0,
                    rect.x,
                    rect.y,
                    SRCCOPY | CAPTUREBLT,
                ) != 0
            };
            if !ok {
                return if src_hwnd.is_some() {
                    Err(
                        "window capture failed (PrintWindow on DIBSection returned false; desktop fallback is disabled)"
                            .to_string(),
                    )
                } else {
                    Err("display capture failed (BitBlt on DIBSection returned false)".to_string())
                };
            }
            // Microsoft CreateDIBSection contract: call GdiFlush before reading DIB bits directly.
            if GdiFlush() == 0 {
                return Err("GdiFlush failed before reading CreateDIBSection pixels".to_string());
            }
            let acquire_ms = t_acq.elapsed().as_millis() as u64;

            let t_read = std::time::Instant::now();
            let row_pitch = (rect.width as usize) * 4;
            let bgra_slice = std::slice::from_raw_parts(bits_ptr as *const u8, bgra_bytes);
            let img = crate::gpu_capture::bgra_pitched_to_rgb(
                bgra_slice,
                rect.width,
                rect.height,
                row_pitch,
            )?;
            let readback_ms = t_read.elapsed().as_millis() as u64;
            selected.restore()?;

            let meta = crate::gpu_capture::CaptureBackendMeta {
                requested_backend: crate::gpu_capture::CaptureBackendKind::GdiDibSection.as_str(),
                actual_backend: crate::gpu_capture::CaptureBackendKind::GdiDibSection.as_str(),
                fallback_used: false,
                fallback_reason: None,
                init_ms,
                acquire_ms,
                readback_ms,
                pixel_format: "GDI_DIBSECTION_32BPP_BGRA",
                row_pitch_bytes: Some(row_pitch as u32),
                hdr_detected: false,
                frame_fresh: Some(true),
                dirty_rects_count: None,
                move_rects_count: None,
                capture_indicator_bypassed: false,
            };
            Ok((img, meta))
        }
    }

    pub(crate) fn capture_window_dib_section_impl(
        hwnd_val: u64,
    ) -> Result<(CapturedFrame, crate::gpu_capture::CaptureBackendMeta), String> {
        set_per_monitor_dpi_aware();
        let hwnd = hwnd_val as HWND;
        if hwnd.is_null() || unsafe { IsWindow(hwnd) == 0 } {
            return Err(format!("window hwnd {hwnd_val} does not exist"));
        }
        if unsafe { IsIconic(hwnd) != 0 } {
            return Err(format!(
                "window hwnd {hwnd_val} is minimized and cannot be captured"
            ));
        }
        let mut rect = RECT::default();
        if unsafe { GetWindowRect(hwnd, &mut rect) == 0 } {
            return Err(format!("GetWindowRect failed for hwnd {hwnd_val}"));
        }
        let w_i32 = rect.right.checked_sub(rect.left).ok_or("invalid width")?;
        let h_i32 = rect.bottom.checked_sub(rect.top).ok_or("invalid height")?;
        if w_i32 <= 0 || h_i32 <= 0 {
            return Err(format!(
                "window hwnd {hwnd_val} has non-positive dimensions ({w_i32}x{h_i32})"
            ));
        }
        let bounds_px = RectPx {
            x: rect.left,
            y: rect.top,
            width: w_i32 as u32,
            height: h_i32 as u32,
        };
        let (image, meta) = capture_rect_gdi_dib_section(Some(hwnd), &bounds_px)?;
        let dpi = window_dpi(hwnd);
        let hmon = unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) };
        let mon_dpi = if hmon.is_null() { dpi } else { monitor_dpi(hmon).0 };
        let dwm_rect = dwm_extended_frame_bounds(hwnd);
        let awareness = window_dpi_awareness(hwnd);
        let (target_bounds_px, geom_meta) = resolve_gdi_window_geometry(
            &bounds_px,
            dwm_rect.as_ref(),
            image.width,
            image.height,
            dpi,
            mon_dpi,
            awareness,
        );
        Ok((
            CapturedFrame {
                image,
                target_bounds_px,
                dpi_x: dpi,
                dpi_y: dpi,
                scale_factor: (dpi as f64 / 96.0 * 100.0).round() / 100.0,
                display_id: monitor_display_id(hmon),
                hwnd: Some(hwnd_val),
                window_geometry: Some(geom_meta),
            },
            meta,
        ))
    }

    pub(crate) fn capture_display_dib_section_impl(
        backend: &dyn GuiBackend,
        display_id: &str,
        crop_rect: Option<&RectPx>,
    ) -> Result<(CapturedFrame, bool, crate::gpu_capture::CaptureBackendMeta), String> {
        let displays = backend.list_displays()?;
        let Some(d) = displays.into_iter().find(|d| d.id == display_id) else {
            return Err(format!("unknown display_id: {display_id}"));
        };
        let (cap_rect, direct) = if let Some(crop) = crop_rect {
            validate_crop_within_bounds(crop, &d.bounds_px)?;
            (crop.clone(), true)
        } else {
            (d.bounds_px.clone(), false)
        };
        let (image, meta) = capture_rect_gdi_dib_section(None, &cap_rect)?;
        Ok((
            CapturedFrame {
                image,
                target_bounds_px: d.bounds_px,
                dpi_x: d.dpi_x,
                dpi_y: d.dpi_y,
                scale_factor: d.scale_factor,
                display_id: Some(d.id),
                hwnd: None,
                window_geometry: None,
            },
            direct,
            meta,
        ))
    }

    pub(crate) fn capture_desktop_dib_section_impl(
        crop_rect: Option<&RectPx>,
    ) -> Result<(CapturedFrame, bool, crate::gpu_capture::CaptureBackendMeta), String> {
        set_per_monitor_dpi_aware();
        let x = unsafe { GetSystemMetrics(SM_XVIRTUALSCREEN) };
        let y = unsafe { GetSystemMetrics(SM_YVIRTUALSCREEN) };
        let w = unsafe { GetSystemMetrics(SM_CXVIRTUALSCREEN) };
        let h = unsafe { GetSystemMetrics(SM_CYVIRTUALSCREEN) };
        if w <= 0 || h <= 0 {
            return Err(format!("virtual desktop has non-positive dimensions ({w}x{h})"));
        }
        let bounds_px = RectPx {
            x,
            y,
            width: w as u32,
            height: h as u32,
        };
        let (cap_rect, direct) = if let Some(crop) = crop_rect {
            validate_crop_within_bounds(crop, &bounds_px)?;
            (crop.clone(), true)
        } else {
            (bounds_px.clone(), false)
        };
        let (image, meta) = capture_rect_gdi_dib_section(None, &cap_rect)?;
        Ok((
            CapturedFrame {
                image,
                target_bounds_px: bounds_px,
                dpi_x: 96,
                dpi_y: 96,
                scale_factor: 1.0,
                display_id: None,
                hwnd: None,
                window_geometry: None,
            },
            direct,
            meta,
        ))
    }
}

pub(crate) fn capture_window_dib_section_native(
    _backend: &dyn GuiBackend,
    hwnd: u64,
) -> Result<(CapturedFrame, crate::gpu_capture::CaptureBackendMeta), String> {
    #[cfg(windows)]
    {
        win_impl::capture_window_dib_section_impl(hwnd)
    }
    #[cfg(not(windows))]
    {
        let _ = hwnd;
        Err("unsupported platform: gdi_dib_section requires Windows".into())
    }
}

pub(crate) fn capture_display_dib_section_native(
    backend: &dyn GuiBackend,
    display_id: &str,
    crop_rect: Option<&RectPx>,
) -> Result<(CapturedFrame, bool, crate::gpu_capture::CaptureBackendMeta), String> {
    #[cfg(windows)]
    {
        win_impl::capture_display_dib_section_impl(backend, display_id, crop_rect)
    }
    #[cfg(not(windows))]
    {
        let _ = (backend, display_id, crop_rect);
        Err("unsupported platform: gdi_dib_section requires Windows".into())
    }
}

pub(crate) fn capture_desktop_dib_section_native(
    crop_rect: Option<&RectPx>,
) -> Result<(CapturedFrame, bool, crate::gpu_capture::CaptureBackendMeta), String> {
    #[cfg(windows)]
    {
        win_impl::capture_desktop_dib_section_impl(crop_rect)
    }
    #[cfg(not(windows))]
    {
        let _ = crop_rect;
        Err("unsupported platform: gdi_dib_section requires Windows".into())
    }
}

#[cfg(all(windows, feature = "gpu-capture"))]
pub(crate) fn query_window_geometry_inputs(
    hwnd_val: u64,
) -> Result<(RectPx, Option<RectPx>, u32, u32, WindowDpiAwareness), String> {
    win_impl::query_window_geometry_inputs_impl(hwnd_val)
}

pub(crate) fn query_window_dwm_bounds_native(hwnd_val: u64) -> Option<RectPx> {
    #[cfg(windows)]
    {
        win_impl::query_window_dwm_bounds_impl(hwnd_val)
    }
    #[cfg(not(windows))]
    {
        let _ = hwnd_val;
        None
    }
}