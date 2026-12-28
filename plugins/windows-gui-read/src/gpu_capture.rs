//! STEP-52A: Opt-in GPU-backed and DIBSection visual capture backends
//! (`gdi`, `gdi_dib_section`, `wgc`, `dxgi`) with honest capability reporting,
//! strict one-shot bounded deadlines, deterministic resource teardown, and
//! fail-closed target isolation.

use crate::codec::RawRgbImage;
#[cfg(all(windows, feature = "gpu-capture"))]
use crate::win32::validate_crop_within_bounds;
use crate::win32::{CapturedFrame, GuiBackend, RectPx};
use serde::Serialize;
use serde_json::{json, Value};
use std::time::Instant;

pub const DEFAULT_CAPTURE_TIMEOUT_MS: u64 = 1_500;
pub const MIN_CAPTURE_TIMEOUT_MS: u64 = 100;
pub const HARD_CAPTURE_TIMEOUT_MS: u64 = 5_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureBackendKind {
    Gdi,
    GdiDibSection,
    Wgc,
    Dxgi,
}

impl CaptureBackendKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gdi => "gdi",
            Self::GdiDibSection => "gdi_dib_section",
            Self::Wgc => "wgc",
            Self::Dxgi => "dxgi",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "gdi" | "default" => Ok(Self::Gdi),
            "gdi_dib_section" | "dib_section" => Ok(Self::GdiDibSection),
            "wgc" | "windows_graphics_capture" => Ok(Self::Wgc),
            "dxgi" | "dxgi_desktop_duplication" => Ok(Self::Dxgi),
            other => Err(format!(
                "unsupported capture_backend '{other}' (expected 'gdi', 'gdi_dib_section', 'wgc', or 'dxgi')"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaptureBackendRequest {
    pub backend: CaptureBackendKind,
    pub allow_fallback: bool,
    pub timeout_ms: u64,
}

impl Default for CaptureBackendRequest {
    fn default() -> Self {
        Self {
            backend: CaptureBackendKind::Gdi,
            allow_fallback: false,
            timeout_ms: DEFAULT_CAPTURE_TIMEOUT_MS,
        }
    }
}

pub fn parse_capture_backend_request(args: &Value) -> Result<CaptureBackendRequest, String> {
    if args.get("backend").is_some_and(|v| !v.is_null()) {
        return Err("unsupported parameter 'backend'; use 'capture_backend' ('gdi', 'gdi_dib_section', 'wgc', or 'dxgi')".into());
    }
    let backend = match args.get("capture_backend") {
        None | Some(Value::Null) => CaptureBackendKind::Gdi,
        Some(v) => {
            let s = v.as_str().ok_or(
                "capture_backend must be a string ('gdi', 'gdi_dib_section', 'wgc', or 'dxgi')",
            )?;
            CaptureBackendKind::parse(s)?
        }
    };
    let allow_fallback = match args.get("allow_fallback") {
        None | Some(Value::Null) => false,
        Some(v) => v.as_bool().ok_or("allow_fallback must be a boolean")?,
    };
    let timeout_ms = match args.get("capture_timeout_ms") {
        None | Some(Value::Null) => DEFAULT_CAPTURE_TIMEOUT_MS,
        Some(v) => {
            let ms = v.as_u64().ok_or("capture_timeout_ms must be an integer")?;
            if !(MIN_CAPTURE_TIMEOUT_MS..=HARD_CAPTURE_TIMEOUT_MS).contains(&ms) {
                return Err(format!(
                    "capture_timeout_ms must be within {MIN_CAPTURE_TIMEOUT_MS}..={HARD_CAPTURE_TIMEOUT_MS}"
                ));
            }
            ms
        }
    };
    Ok(CaptureBackendRequest {
        backend,
        allow_fallback,
        timeout_ms,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct CaptureBackendMeta {
    pub requested_backend: &'static str,
    pub actual_backend: &'static str,
    pub fallback_used: bool,
    pub fallback_reason: Option<String>,
    pub init_ms: u64,
    pub acquire_ms: u64,
    pub readback_ms: u64,
    pub pixel_format: &'static str,
    pub row_pitch_bytes: Option<u32>,
    pub hdr_detected: bool,
    pub frame_fresh: Option<bool>,
    pub dirty_rects_count: Option<usize>,
    pub move_rects_count: Option<usize>,
    pub capture_indicator_bypassed: bool,
}

impl CaptureBackendMeta {
    pub fn gdi_default(requested: CaptureBackendKind, elapsed_ms: u64) -> Self {
        Self {
            requested_backend: requested.as_str(),
            actual_backend: CaptureBackendKind::Gdi.as_str(),
            fallback_used: false,
            fallback_reason: None,
            init_ms: 0,
            acquire_ms: elapsed_ms,
            readback_ms: 0,
            pixel_format: "GDI_32BPP_BGRA",
            row_pitch_bytes: None,
            hdr_detected: false,
            frame_fresh: Some(true),
            dirty_rects_count: None,
            move_rects_count: None,
            capture_indicator_bypassed: false,
        }
    }
}

pub(crate) fn bgra_pitched_to_rgb(
    src: &[u8],
    width: u32,
    height: u32,
    row_pitch: usize,
) -> Result<RawRgbImage, String> {
    if width == 0 || height == 0 {
        return Err("capture surface has zero width or height".into());
    }
    let row_bytes = (width as usize)
        .checked_mul(4)
        .ok_or("capture row width overflow")?;
    if row_pitch < row_bytes {
        return Err(format!(
            "invalid surface row_pitch {row_pitch} < expected row bytes {row_bytes}"
        ));
    }
    let min_required = (height as usize)
        .saturating_sub(1)
        .checked_mul(row_pitch)
        .and_then(|v| v.checked_add(row_bytes))
        .ok_or("capture surface byte size overflow")?;
    if src.len() < min_required {
        return Err(format!(
            "mapped surface buffer too small: {} < required {}",
            src.len(),
            min_required
        ));
    }
    let rgb_len = (width as usize)
        .checked_mul(height as usize)
        .and_then(|p| p.checked_mul(3))
        .ok_or("RGB output size overflow")?;
    let mut rgb = Vec::with_capacity(rgb_len);
    for y in 0..(height as usize) {
        let row_start = y * row_pitch;
        let row = &src[row_start..row_start + row_bytes];
        for px in row.as_chunks::<4>().0 {
            rgb.push(px[2]);
            rgb.push(px[1]);
            rgb.push(px[0]);
        }
    }
    Ok(RawRgbImage { width, height, rgb })
}

pub fn handle_list_capture_backends() -> Result<Value, String> {
    let t0 = Instant::now();
    #[cfg(all(windows, feature = "gpu-capture"))]
    {
        let probe = native_gpu::probe_gpu_capabilities();
        Ok(json!({
            "default_backend": "gdi",
            "request_parameter": "capture_backend",
            "rejected_aliases": ["backend"],
            "capture_indicator_bypass_disabled": true,
            "continuous_background_capture": false,
            "window_desktop_fallback_disabled": true,
            "fidelity_guidance": {
                "default_policy": "Keep capture_backend='gdi' as the fast default (zero GPU init overhead); opt in explicitly to capture_backend='wgc' when DWM-composited visual fidelity or verified physical coordinates on DPI-virtualized windows are required.",
                "gdi_caveats": "GDI PrintWindow uses GetWindowRect origin (including Windows invisible resize borders). On DPI-virtualized windows (e.g. DPI-unaware or mismatched-DPI system-aware windows on scaled displays) or certain DirectComposition/layered child controls, PrintWindow may show unscaled right/bottom margins or omit some rendered content (not universal across all GDI windows). When DPI virtualization breaks 1:1 physical mapping, cropped/element/OCR operations fail closed and recommend capture_backend='wgc'.",
                "wgc_caveats": "WGC CreateForWindow captures the DWM-composited visible frame (DWMWA_EXTENDED_FRAME_BOUNDS) with higher one-shot startup latency. It avoids PrintWindow DPI-unaware margins in tested fixtures, but does not eliminate every capture limitation (e.g. protected/DRM/WDA_EXCLUDEFROMCAPTURE surfaces, some UWP/CoreWindow HWNDs returning E_INVALIDARG, OS capture border indicator, or startup overhead)."
            },
            "adapter_name": probe.adapter_name,
            "backends": [
                {
                    "id": "gdi",
                    "available": true,
                    "target_types": ["window", "display", "desktop"],
                    "mechanism": "PrintWindow(PW_RENDERFULLCONTENT) / BitBlt + GetDIBits",
                    "notes": "Default per-RPC backend; zero GPU cold-start overhead; window capture never falls back to desktop."
                },
                {
                    "id": "gdi_dib_section",
                    "available": true,
                    "target_types": ["window", "display", "desktop"],
                    "mechanism": "CreateDIBSection + PrintWindow/BitBlt + GdiFlush direct readback",
                    "notes": "Avoids separate GetDIBits copy while keeping zero GPU init overhead."
                },
                {
                    "id": "wgc",
                    "available": probe.wgc_supported,
                    "target_types": ["window", "display"],
                    "mechanism": "Windows.Graphics.Capture CreateForWindow/CreateForMonitor + Direct3D11CaptureFramePool::CreateFreeThreaded + D3D11 staging readback",
                    "notes": probe.wgc_note
                },
                {
                    "id": "dxgi",
                    "available": probe.dxgi_supported,
                    "target_types": ["display"],
                    "mechanism": "IDXGIOutput1::DuplicateOutput + AcquireNextFrame + D3D11 staging readback (display-only)",
                    "notes": probe.dxgi_note
                }
            ],
            "plugin_total_ms": t0.elapsed().as_millis() as u64,
        }))
    }
    #[cfg(not(all(windows, feature = "gpu-capture")))]
    {
        Ok(json!({
            "default_backend": "gdi",
            "request_parameter": "capture_backend",
            "rejected_aliases": ["backend"],
            "capture_indicator_bypass_disabled": true,
            "continuous_background_capture": false,
            "window_desktop_fallback_disabled": true,
            "fidelity_guidance": {
                "default_policy": "Keep capture_backend='gdi' as the fast default; opt in explicitly to capture_backend='wgc' (when gpu-capture is compiled) for DWM-composited visible bounds or DPI-virtualized windows.",
                "gdi_caveats": "GDI PrintWindow uses GetWindowRect origin; DPI-virtualized windows do not provide 1:1 physical mapping under GDI PrintWindow.",
                "wgc_caveats": "WGC requires the gpu-capture feature on Windows and still has OS-level limitations (e.g. protected surfaces, some UWP/CoreWindow HWNDs, higher one-shot startup latency)."
            },
            "adapter_name": null,
            "backends": [
                {"id": "gdi", "available": cfg!(windows), "target_types": ["window", "display", "desktop"]},
                {"id": "gdi_dib_section", "available": cfg!(windows), "target_types": ["window", "display", "desktop"]},
                {"id": "wgc", "available": false, "target_types": ["window", "display"]},
                {"id": "dxgi", "available": false, "target_types": ["display"]}
            ],
            "plugin_total_ms": t0.elapsed().as_millis() as u64,
        }))
    }
}

pub fn capture_window_with_backend(
    backend: &dyn GuiBackend,
    hwnd: u64,
    req: CaptureBackendRequest,
) -> Result<(CapturedFrame, CaptureBackendMeta), String> {
    if req.backend == CaptureBackendKind::Dxgi {
        return Err(
            "dxgi_display_only: DXGI Desktop Duplication only supports target_type='display' (window capture is prohibited to prevent exposing occluding windows/desktop)"
                .into(),
        );
    }

    if backend.backend_kind() == "mock_synthetic" {
        let t0 = Instant::now();
        let frame = backend.capture_window(hwnd)?;
        let elapsed = t0.elapsed().as_millis() as u64;
        let mut meta = CaptureBackendMeta::gdi_default(req.backend, elapsed);
        meta.actual_backend = match req.backend {
            CaptureBackendKind::Gdi => "gdi",
            CaptureBackendKind::GdiDibSection => "gdi_dib_section",
            CaptureBackendKind::Wgc => "wgc_mock",
            CaptureBackendKind::Dxgi => unreachable!(),
        };
        return Ok((frame, meta));
    }

    let gdi_fallback =
        |reason: Option<String>| -> Result<(CapturedFrame, CaptureBackendMeta), String> {
            let t0 = Instant::now();
            let frame = backend.capture_window(hwnd)?;
            let mut meta =
                CaptureBackendMeta::gdi_default(req.backend, t0.elapsed().as_millis() as u64);
            if let Some(r) = reason {
                meta.fallback_used = true;
                meta.fallback_reason = Some(r);
            }
            Ok((frame, meta))
        };

    match req.backend {
        CaptureBackendKind::Gdi => gdi_fallback(None),
        CaptureBackendKind::GdiDibSection => {
            match crate::win32::capture_window_dib_section_native(backend, hwnd) {
                Ok((frame, meta)) => Ok((frame, meta)),
                Err(err) if req.allow_fallback => gdi_fallback(Some(err)),
                Err(err) => Err(err),
            }
        }
        CaptureBackendKind::Wgc => {
            #[cfg(all(windows, feature = "gpu-capture"))]
            {
                let windows = backend.list_windows()?;
                let win = windows
                    .into_iter()
                    .find(|w| w.hwnd == hwnd)
                    .ok_or_else(|| format!("target window hwnd {hwnd} not found"))?;
                if win.is_minimized {
                    let err = format!(
                        "wgc_window_minimized: target window hwnd {hwnd} is minimized (cannot capture minimized window)"
                    );
                    return if req.allow_fallback {
                        gdi_fallback(Some(err))
                    } else {
                        Err(err)
                    };
                }
                match native_gpu::capture_wgc_window(hwnd, &win, req.timeout_ms) {
                    Ok((frame, meta)) => Ok((frame, meta)),
                    Err(err) if req.allow_fallback => gdi_fallback(Some(err)),
                    Err(err) => Err(err),
                }
            }
            #[cfg(not(all(windows, feature = "gpu-capture")))]
            {
                let err =
                    "wgc_unavailable: built without gpu-capture feature or non-Windows".to_string();
                if req.allow_fallback {
                    gdi_fallback(Some(err))
                } else {
                    Err(err)
                }
            }
        }
        CaptureBackendKind::Dxgi => unreachable!(),
    }
}

pub fn capture_display_with_backend(
    backend: &dyn GuiBackend,
    display_id: &str,
    crop_rect_px: Option<&RectPx>,
    req: CaptureBackendRequest,
) -> Result<(CapturedFrame, bool, CaptureBackendMeta), String> {
    if backend.backend_kind() == "mock_synthetic" {
        let t0 = Instant::now();
        let (frame, direct) = if let Some(crop) = crop_rect_px {
            if let Some(region) = backend.capture_display_region(display_id, crop)? {
                (region, true)
            } else {
                (backend.capture_display(display_id)?, false)
            }
        } else {
            (backend.capture_display(display_id)?, false)
        };
        let mut meta =
            CaptureBackendMeta::gdi_default(req.backend, t0.elapsed().as_millis() as u64);
        meta.actual_backend = req.backend.as_str();
        return Ok((frame, direct, meta));
    }

    let gdi_fallback =
        |reason: Option<String>| -> Result<(CapturedFrame, bool, CaptureBackendMeta), String> {
            let t0 = Instant::now();
            let (frame, direct) = if let Some(crop) = crop_rect_px {
                if let Some(region) = backend.capture_display_region(display_id, crop)? {
                    (region, true)
                } else {
                    (backend.capture_display(display_id)?, false)
                }
            } else {
                (backend.capture_display(display_id)?, false)
            };
            let mut meta =
                CaptureBackendMeta::gdi_default(req.backend, t0.elapsed().as_millis() as u64);
            if let Some(r) = reason {
                meta.fallback_used = true;
                meta.fallback_reason = Some(r);
            }
            Ok((frame, direct, meta))
        };

    match req.backend {
        CaptureBackendKind::Gdi => gdi_fallback(None),
        CaptureBackendKind::GdiDibSection => {
            match crate::win32::capture_display_dib_section_native(backend, display_id, crop_rect_px)
            {
                Ok((frame, direct, meta)) => Ok((frame, direct, meta)),
                Err(err) if req.allow_fallback => gdi_fallback(Some(err)),
                Err(err) => Err(err),
            }
        }
        CaptureBackendKind::Wgc => {
            #[cfg(all(windows, feature = "gpu-capture"))]
            {
                let displays = backend.list_displays()?;
                let disp = displays
                    .into_iter()
                    .find(|d| d.id == display_id)
                    .ok_or_else(|| format!("unknown display_id: {display_id}"))?;
                if let Some(crop) = crop_rect_px {
                    validate_crop_within_bounds(crop, &disp.bounds_px)?;
                }
                match native_gpu::capture_wgc_display(&disp, req.timeout_ms) {
                    Ok((frame, meta)) => Ok((frame, false, meta)),
                    Err(err) if req.allow_fallback => gdi_fallback(Some(err)),
                    Err(err) => Err(err),
                }
            }
            #[cfg(not(all(windows, feature = "gpu-capture")))]
            {
                let err =
                    "wgc_unavailable: built without gpu-capture feature or non-Windows".to_string();
                if req.allow_fallback {
                    gdi_fallback(Some(err))
                } else {
                    Err(err)
                }
            }
        }
        CaptureBackendKind::Dxgi => {
            #[cfg(all(windows, feature = "gpu-capture"))]
            {
                let displays = backend.list_displays()?;
                let disp = displays
                    .into_iter()
                    .find(|d| d.id == display_id)
                    .ok_or_else(|| format!("unknown display_id: {display_id}"))?;
                if let Some(crop) = crop_rect_px {
                    validate_crop_within_bounds(crop, &disp.bounds_px)?;
                }
                match native_gpu::capture_dxgi_display(&disp, req.timeout_ms) {
                    Ok((frame, meta)) => Ok((frame, false, meta)),
                    Err(err) if req.allow_fallback => gdi_fallback(Some(err)),
                    Err(err) => Err(err),
                }
            }
            #[cfg(not(all(windows, feature = "gpu-capture")))]
            {
                let err = "dxgi_unavailable: built without gpu-capture feature or non-Windows"
                    .to_string();
                if req.allow_fallback {
                    gdi_fallback(Some(err))
                } else {
                    Err(err)
                }
            }
        }
    }
}

pub fn capture_desktop_with_backend(
    backend: &dyn GuiBackend,
    crop_rect_px: Option<&RectPx>,
    req: CaptureBackendRequest,
) -> Result<(CapturedFrame, bool, CaptureBackendMeta), String> {
    match req.backend {
        CaptureBackendKind::Wgc => Err(
            "wgc_desktop_unsupported: WGC requires an explicit target_type='window' or 'display'"
                .into(),
        ),
        CaptureBackendKind::Dxgi => Err(
            "dxgi_display_only: DXGI Desktop Duplication requires an explicit target_type='display'"
                .into(),
        ),
        CaptureBackendKind::Gdi => {
            let t0 = Instant::now();
            let (frame, direct) = if let Some(crop) = crop_rect_px {
                if let Some(region) = backend.capture_desktop_region(crop)? {
                    (region, true)
                } else {
                    (backend.capture_desktop()?, false)
                }
            } else {
                (backend.capture_desktop()?, false)
            };
            Ok((
                frame,
                direct,
                CaptureBackendMeta::gdi_default(req.backend, t0.elapsed().as_millis() as u64),
            ))
        }
        CaptureBackendKind::GdiDibSection => {
            if backend.backend_kind() == "mock_synthetic" {
                let t0 = Instant::now();
                let frame = backend.capture_desktop()?;
                let mut meta =
                    CaptureBackendMeta::gdi_default(req.backend, t0.elapsed().as_millis() as u64);
                meta.actual_backend = "gdi_dib_section";
                return Ok((frame, false, meta));
            }
            match crate::win32::capture_desktop_dib_section_native(crop_rect_px) {
                Ok((frame, direct, meta)) => Ok((frame, direct, meta)),
                Err(err) if req.allow_fallback => {
                    let t0 = Instant::now();
                    let (frame, direct) = if let Some(crop) = crop_rect_px {
                        if let Some(region) = backend.capture_desktop_region(crop)? {
                            (region, true)
                        } else {
                            (backend.capture_desktop()?, false)
                        }
                    } else {
                        (backend.capture_desktop()?, false)
                    };
                    let mut meta = CaptureBackendMeta::gdi_default(
                        req.backend,
                        t0.elapsed().as_millis() as u64,
                    );
                    meta.fallback_used = true;
                    meta.fallback_reason = Some(err);
                    Ok((frame, direct, meta))
                }
                Err(err) => Err(err),
            }
        }
    }
}

#[cfg(all(windows, feature = "gpu-capture"))]
pub(crate) mod native_gpu {
    use super::{bgra_pitched_to_rgb, CaptureBackendKind, CaptureBackendMeta};
    use crate::codec::RawRgbImage;
    use crate::win32::{CapturedFrame, DisplayInfo, RectPx, WindowInfo};
    use std::ffi::c_void;
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};
    use windows::core::{Interface, BOOL};
    use windows::Foundation::TypedEventHandler;
    use windows::Graphics::Capture::{
        Direct3D11CaptureFrame, Direct3D11CaptureFramePool, GraphicsCaptureItem,
        GraphicsCaptureSession,
    };
    use windows::Graphics::DirectX::Direct3D11::IDirect3DDevice;
    use windows::Graphics::DirectX::DirectXPixelFormat;
    use windows::Win32::Foundation::{HWND, LPARAM, RECT};
    use windows::Win32::Graphics::Direct3D::{
        D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_UNKNOWN, D3D_FEATURE_LEVEL_11_0,
    };
    use windows::Win32::Graphics::Direct3D11::{
        D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D,
        D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAPPED_SUBRESOURCE,
        D3D11_MAP_READ, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
    };
    use windows::Win32::Graphics::Dxgi::Common::{
        DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_FORMAT_R16G16B16A16_FLOAT,
    };
    use windows::Win32::Graphics::Dxgi::{
        CreateDXGIFactory1, IDXGIAdapter1, IDXGIDevice, IDXGIFactory1, IDXGIOutput1,
        IDXGIOutputDuplication, IDXGIResource, DXGI_ERROR_ACCESS_LOST, DXGI_ERROR_NOT_FOUND,
        DXGI_ERROR_WAIT_TIMEOUT, DXGI_OUTDUPL_FRAME_INFO, DXGI_OUTDUPL_MOVE_RECT,
    };
    use windows::Win32::Graphics::Gdi::{
        EnumDisplayMonitors, GetMonitorInfoW, HDC, HMONITOR, MONITORINFO,
    };
    use windows::Win32::System::WinRT::Direct3D11::{
        CreateDirect3D11DeviceFromDXGIDevice, IDirect3DDxgiInterfaceAccess,
    };
    use windows::Win32::System::WinRT::Graphics::Capture::IGraphicsCaptureItemInterop;
    use windows::Win32::System::WinRT::{RoInitialize, RO_INIT_MULTITHREADED};

    pub struct GpuProbe {
        pub adapter_name: Option<String>,
        pub wgc_supported: bool,
        pub wgc_note: String,
        pub dxgi_supported: bool,
        pub dxgi_note: String,
    }

    /// Initialize the process-wide WinRT MTA once without calling `RoUninitialize`
    /// while `Direct3D11CaptureFramePool::CreateFreeThreaded` background worker
    /// threads may still be releasing COM/WinRT references during teardown.
    fn ensure_ro_mta_init() -> Result<(), String> {
        static INIT: std::sync::OnceLock<Result<(), String>> = std::sync::OnceLock::new();
        INIT.get_or_init(|| unsafe {
            match RoInitialize(RO_INIT_MULTITHREADED) {
                Ok(()) => Ok(()),
                Err(e) if e.code().0 == -2147417850i32 => Ok(()),
                Err(e) => Err(format!("RoInitialize failed: {e}")),
            }
        })
        .clone()
    }

    struct WgcTeardownGuard {
        session: Option<GraphicsCaptureSession>,
        pool: Option<Direct3D11CaptureFramePool>,
    }
    impl Drop for WgcTeardownGuard {
        fn drop(&mut self) {
            if let Some(s) = self.session.take() {
                let _ = s.Close();
            }
            if let Some(p) = self.pool.take() {
                let _ = p.Close();
            }
        }
    }

    pub fn probe_gpu_capabilities() -> GpuProbe {
        let _ = ensure_ro_mta_init();
        let wgc_supported = GraphicsCaptureSession::IsSupported().unwrap_or(false);
        let mut adapter_name = None;
        let mut dxgi_outputs = 0usize;
        if let Ok(factory) = unsafe { CreateDXGIFactory1::<IDXGIFactory1>() } {
            let mut idx = 0u32;
            while let Ok(adapter) = unsafe { factory.EnumAdapters1(idx) } {
                if adapter_name.is_none() {
                    if let Ok(desc) = unsafe { adapter.GetDesc1() } {
                        let end = desc
                            .Description
                            .iter()
                            .position(|&c| c == 0)
                            .unwrap_or(desc.Description.len());
                        adapter_name = Some(String::from_utf16_lossy(&desc.Description[..end]));
                    }
                }
                let mut oidx = 0u32;
                while let Ok(output) = unsafe { adapter.EnumOutputs(oidx) } {
                    if output.cast::<IDXGIOutput1>().is_ok() {
                        dxgi_outputs += 1;
                    }
                    oidx += 1;
                }
                idx += 1;
            }
        }
        GpuProbe {
            adapter_name,
            wgc_supported,
            wgc_note: if wgc_supported {
                "Supported on this OS/GPU; one-shot bounded capture; capture indicator is never bypassed.".into()
            } else {
                "GraphicsCaptureSession::IsSupported() returned false on this host.".into()
            },
            dxgi_supported: dxgi_outputs > 0,
            dxgi_note: if dxgi_outputs > 0 {
                format!("DXGI 1.2+ Desktop Duplication available across {dxgi_outputs} output(s); display-only.")
            } else {
                "No DXGI 1.2+ desktop outputs available (headless or unsupported driver).".into()
            },
        }
    }

    fn create_d3d11_device_default() -> Result<(ID3D11Device, ID3D11DeviceContext), String> {
        let mut device: Option<ID3D11Device> = None;
        let mut context: Option<ID3D11DeviceContext> = None;
        let levels = [D3D_FEATURE_LEVEL_11_0];
        unsafe {
            D3D11CreateDevice(
                None,
                D3D_DRIVER_TYPE_HARDWARE,
                Default::default(),
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                Some(&levels),
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut context),
            )
            .map_err(|e| format!("D3D11CreateDevice failed: {e}"))?;
        }
        Ok((
            device.ok_or("D3D11CreateDevice returned null device")?,
            context.ok_or("D3D11CreateDevice returned null context")?,
        ))
    }

    fn create_d3d11_device_for_adapter(
        adapter: &IDXGIAdapter1,
    ) -> Result<(ID3D11Device, ID3D11DeviceContext), String> {
        let mut device: Option<ID3D11Device> = None;
        let mut context: Option<ID3D11DeviceContext> = None;
        let levels = [D3D_FEATURE_LEVEL_11_0];
        unsafe {
            D3D11CreateDevice(
                adapter,
                D3D_DRIVER_TYPE_UNKNOWN,
                Default::default(),
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                Some(&levels),
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut context),
            )
            .map_err(|e| format!("D3D11CreateDevice(adapter) failed: {e}"))?;
        }
        Ok((
            device.ok_or("D3D11CreateDevice returned null device")?,
            context.ok_or("D3D11CreateDevice returned null context")?,
        ))
    }

    fn readback_texture_bgra(
        device: &ID3D11Device,
        context: &ID3D11DeviceContext,
        src_tex: &ID3D11Texture2D,
    ) -> Result<(RawRgbImage, &'static str, u32, bool), String> {
        let mut desc = D3D11_TEXTURE2D_DESC::default();
        unsafe { src_tex.GetDesc(&mut desc) };

        if desc.Format == DXGI_FORMAT_R16G16B16A16_FLOAT {
            return Err(
                "hdr_surface_unsupported: captured surface is DXGI_FORMAT_R16G16B16A16_FLOAT (HDR); SDR BGRA8 conversion is not yet enabled"
                    .into(),
            );
        }
        if desc.Format != DXGI_FORMAT_B8G8R8A8_UNORM {
            return Err(format!(
                "unsupported_surface_format: expected DXGI_FORMAT_B8G8R8A8_UNORM, got format {:?}",
                desc.Format
            ));
        }

        let staging_desc = D3D11_TEXTURE2D_DESC {
            Width: desc.Width,
            Height: desc.Height,
            MipLevels: 1,
            ArraySize: 1,
            Format: desc.Format,
            SampleDesc: desc.SampleDesc,
            Usage: D3D11_USAGE_STAGING,
            BindFlags: 0,
            CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
            MiscFlags: 0,
        };
        let mut staging: Option<ID3D11Texture2D> = None;
        unsafe {
            device
                .CreateTexture2D(&staging_desc, None, Some(&mut staging))
                .map_err(|e| format!("CreateTexture2D(staging) failed: {e}"))?;
        }
        let staging = staging.ok_or("CreateTexture2D returned null staging texture")?;
        unsafe { context.CopyResource(&staging, src_tex) };

        let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
        unsafe {
            context
                .Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
                .map_err(|e| format!("ID3D11DeviceContext::Map failed: {e}"))?;
        }
        if mapped.pData.is_null() {
            unsafe { context.Unmap(&staging, 0) };
            return Err("ID3D11DeviceContext::Map returned null pData".into());
        }
        let row_pitch = mapped.RowPitch;
        let total_bytes = (desc.Height as usize)
            .checked_mul(row_pitch as usize)
            .ok_or_else(|| {
                unsafe { context.Unmap(&staging, 0) };
                "mapped staging texture size overflow".to_string()
            })?;
        let slice = unsafe { std::slice::from_raw_parts(mapped.pData as *const u8, total_bytes) };
        let img_res = bgra_pitched_to_rgb(slice, desc.Width, desc.Height, row_pitch as usize);
        unsafe { context.Unmap(&staging, 0) };
        let img = img_res?;
        Ok((img, "DXGI_FORMAT_B8G8R8A8_UNORM", row_pitch, false))
    }

    fn find_hmonitor_for_bounds(bounds: &RectPx) -> Result<HMONITOR, String> {
        struct Search {
            target: RectPx,
            found: Option<HMONITOR>,
        }
        unsafe extern "system" fn cb(
            hmon: HMONITOR,
            _hdc: HDC,
            _lprc: *mut RECT,
            lparam: LPARAM,
        ) -> BOOL {
            let state = &mut *(lparam.0 as *mut Search);
            let mut mi = MONITORINFO {
                cbSize: std::mem::size_of::<MONITORINFO>() as u32,
                ..Default::default()
            };
            if GetMonitorInfoW(hmon, &mut mi).as_bool() {
                let r = mi.rcMonitor;
                if r.left == state.target.x
                    && r.top == state.target.y
                    && (r.right - r.left) as u32 == state.target.width
                    && (r.bottom - r.top) as u32 == state.target.height
                {
                    state.found = Some(hmon);
                    return BOOL(0);
                }
            }
            BOOL(1)
        }
        let mut state = Search {
            target: bounds.clone(),
            found: None,
        };
        unsafe {
            let _ = EnumDisplayMonitors(
                None,
                None,
                Some(cb),
                LPARAM(&mut state as *mut Search as isize),
            );
        }
        state.found.ok_or_else(|| {
            format!(
                "wgc_monitor_not_found: could not resolve HMONITOR for bounds ({},{} {}x{})",
                bounds.x, bounds.y, bounds.width, bounds.height
            )
        })
    }

    fn capture_wgc_item_oneshot(
        item: &GraphicsCaptureItem,
        timeout_ms: u64,
        t_init_start: Instant,
    ) -> Result<(RawRgbImage, CaptureBackendMeta), String> {
        let size = item
            .Size()
            .map_err(|e| format!("GraphicsCaptureItem::Size failed: {e}"))?;
        if size.Width <= 0 || size.Height <= 0 {
            return Err(format!(
                "wgc_empty_target: capture item reported non-positive size ({}x{})",
                size.Width, size.Height
            ));
        }
        let (device, context) = create_d3d11_device_default()?;
        let dxgi_device: IDXGIDevice = device
            .cast()
            .map_err(|e| format!("ID3D11Device -> IDXGIDevice cast failed: {e}"))?;
        let inspectable = unsafe { CreateDirect3D11DeviceFromDXGIDevice(&dxgi_device) }
            .map_err(|e| format!("CreateDirect3D11DeviceFromDXGIDevice failed: {e}"))?;
        let winrt_device: IDirect3DDevice = inspectable
            .cast()
            .map_err(|e| format!("IDirect3DDevice cast failed: {e}"))?;

        let pool = Direct3D11CaptureFramePool::CreateFreeThreaded(
            &winrt_device,
            DirectXPixelFormat::B8G8R8A8UIntNormalized,
            1,
            size,
        )
        .map_err(|e| format!("Direct3D11CaptureFramePool::CreateFreeThreaded failed: {e}"))?;

        let slot: Arc<(Mutex<Option<Direct3D11CaptureFrame>>, Condvar)> =
            Arc::new((Mutex::new(None), Condvar::new()));
        let slot_cb = Arc::clone(&slot);
        let token = pool
            .FrameArrived(&TypedEventHandler::<
                Direct3D11CaptureFramePool,
                windows::core::IInspectable,
            >::new(move |sender, _| {
                if let Some(p) = sender.as_ref() {
                    if let Ok(frame) = p.TryGetNextFrame() {
                        let (lock, cv) = &*slot_cb;
                        if let Ok(mut guard) = lock.lock() {
                            if guard.is_none() {
                                *guard = Some(frame);
                                cv.notify_one();
                            }
                        }
                    }
                }
                Ok(())
            }))
            .map_err(|e| format!("FrameArrived registration failed: {e}"))?;

        let session = pool
            .CreateCaptureSession(item)
            .map_err(|e| format!("CreateCaptureSession failed: {e}"))?;
        let init_ms = t_init_start.elapsed().as_millis() as u64;

        let mut guard_teardown = WgcTeardownGuard {
            session: Some(session.clone()),
            pool: Some(pool.clone()),
        };

        let t_acquire = Instant::now();
        session
            .StartCapture()
            .map_err(|e| format!("GraphicsCaptureSession::StartCapture failed: {e}"))?;

        let deadline = Duration::from_millis(timeout_ms);
        let frame_opt = {
            let (lock, cv) = &*slot;
            let mut guard = lock
                .lock()
                .map_err(|_| "WGC frame mutex poisoned".to_string())?;
            let wait_start = Instant::now();
            while guard.is_none() {
                let elapsed = wait_start.elapsed();
                if elapsed >= deadline {
                    break;
                }
                let (g, res) = cv
                    .wait_timeout(guard, deadline - elapsed)
                    .map_err(|_| "WGC frame condvar wait poisoned".to_string())?;
                guard = g;
                if res.timed_out() {
                    break;
                }
            }
            guard.take()
        };
        let acquire_ms = t_acquire.elapsed().as_millis() as u64;

        let _ = pool.RemoveFrameArrived(token);
        let frame = match frame_opt {
            Some(f) => f,
            None => {
                drop(guard_teardown);
                return Err(format!(
                    "wgc_capture_timeout: no frame arrived within {timeout_ms}ms"
                ));
            }
        };

        let t_readback = Instant::now();
        let surface = frame
            .Surface()
            .map_err(|e| format!("Direct3D11CaptureFrame::Surface failed: {e}"))?;
        let access: IDirect3DDxgiInterfaceAccess = surface
            .cast()
            .map_err(|e| format!("IDirect3DDxgiInterfaceAccess cast failed: {e}"))?;
        let tex: ID3D11Texture2D = unsafe { access.GetInterface() }
            .map_err(|e| format!("GetInterface<ID3D11Texture2D> failed: {e}"))?;
        let (img, pixel_format, row_pitch, hdr_detected) =
            readback_texture_bgra(&device, &context, &tex)?;
        let _ = frame.Close();
        let readback_ms = t_readback.elapsed().as_millis() as u64;

        if let Some(s) = guard_teardown.session.take() {
            let _ = s.Close();
        }
        if let Some(p) = guard_teardown.pool.take() {
            let _ = p.Close();
        }

        Ok((
            img,
            CaptureBackendMeta {
                requested_backend: CaptureBackendKind::Wgc.as_str(),
                actual_backend: CaptureBackendKind::Wgc.as_str(),
                fallback_used: false,
                fallback_reason: None,
                init_ms,
                acquire_ms,
                readback_ms,
                pixel_format,
                row_pitch_bytes: Some(row_pitch),
                hdr_detected,
                frame_fresh: Some(true),
                dirty_rects_count: None,
                move_rects_count: None,
                capture_indicator_bypassed: false,
            },
        ))
    }

    pub fn capture_wgc_window(
        hwnd_val: u64,
        win: &WindowInfo,
        timeout_ms: u64,
    ) -> Result<(CapturedFrame, CaptureBackendMeta), String> {
        let t_init = Instant::now();
        ensure_ro_mta_init()?;
        if !GraphicsCaptureSession::IsSupported().unwrap_or(false) {
            return Err(
                "wgc_unsupported: Windows.Graphics.Capture is not supported on this OS".into(),
            );
        }
        let interop = windows::core::factory::<GraphicsCaptureItem, IGraphicsCaptureItemInterop>()
            .map_err(|e| format!("IGraphicsCaptureItemInterop activation failed: {e}"))?;
        let item: GraphicsCaptureItem =
            unsafe { interop.CreateForWindow(HWND(hwnd_val as *mut c_void)) }.map_err(|e| {
                format!("IGraphicsCaptureItemInterop::CreateForWindow({hwnd_val}) failed: {e}")
            })?;
        let (image, meta) = capture_wgc_item_oneshot(&item, timeout_ms, t_init)?;
        let (win_rect, dwm_bounds, win_dpi, mon_dpi, awareness) =
            crate::win32::query_window_geometry_inputs(hwnd_val).unwrap_or_else(|_| {
                (win.bounds_px.clone(), None, win.dpi, win.dpi, crate::win32::WindowDpiAwareness::Unknown)
            });
        let (target_bounds_px, geom_meta) = crate::win32::resolve_wgc_window_geometry(
            &win_rect, dwm_bounds.as_ref(), image.width, image.height, win_dpi, mon_dpi, awareness,
        );
        Ok((
            CapturedFrame {
                image,
                target_bounds_px,
                dpi_x: win_dpi,
                dpi_y: win_dpi,
                scale_factor: (win_dpi as f64 / 96.0 * 100.0).round() / 100.0,
                display_id: win.display_id.clone(),
                hwnd: Some(hwnd_val),
                window_geometry: Some(geom_meta),
            },
            meta,
        ))
    }

    pub fn capture_wgc_display(
        disp: &DisplayInfo,
        timeout_ms: u64,
    ) -> Result<(CapturedFrame, CaptureBackendMeta), String> {
        let t_init = Instant::now();
        ensure_ro_mta_init()?;
        if !GraphicsCaptureSession::IsSupported().unwrap_or(false) {
            return Err(
                "wgc_unsupported: Windows.Graphics.Capture is not supported on this OS".into(),
            );
        }
        let hmon = find_hmonitor_for_bounds(&disp.bounds_px)?;
        let interop = windows::core::factory::<GraphicsCaptureItem, IGraphicsCaptureItemInterop>()
            .map_err(|e| format!("IGraphicsCaptureItemInterop activation failed: {e}"))?;
        let item: GraphicsCaptureItem = unsafe { interop.CreateForMonitor(hmon) }
            .map_err(|e| format!("IGraphicsCaptureItemInterop::CreateForMonitor failed: {e}"))?;
        let (image, meta) = capture_wgc_item_oneshot(&item, timeout_ms, t_init)?;
        Ok((
            CapturedFrame {
                image,
                target_bounds_px: disp.bounds_px.clone(),
                dpi_x: disp.dpi_x,
                dpi_y: disp.dpi_y,
                scale_factor: disp.scale_factor,
                display_id: Some(disp.id.clone()),
                hwnd: None,
                window_geometry: None,
            },
            meta,
        ))
    }

    fn query_dxgi_dirty_move_counts(
        dupl: &IDXGIOutputDuplication,
        total_meta_bytes: u32,
    ) -> (Option<usize>, Option<usize>) {
        if total_meta_bytes == 0 {
            return (Some(0), Some(0));
        }
        let mut move_count = None;
        let mut dirty_count = None;

        let max_moves =
            (total_meta_bytes as usize / std::mem::size_of::<DXGI_OUTDUPL_MOVE_RECT>()).max(1);
        let mut move_buf = vec![DXGI_OUTDUPL_MOVE_RECT::default(); max_moves];
        let mut move_bytes_req = 0u32;
        if unsafe {
            dupl.GetFrameMoveRects(
                (move_buf.len() * std::mem::size_of::<DXGI_OUTDUPL_MOVE_RECT>()) as u32,
                move_buf.as_mut_ptr(),
                &mut move_bytes_req,
            )
        }
        .is_ok()
        {
            move_count =
                Some(move_bytes_req as usize / std::mem::size_of::<DXGI_OUTDUPL_MOVE_RECT>());
        }

        let max_dirty = (total_meta_bytes as usize / std::mem::size_of::<RECT>()).max(1);
        let mut dirty_buf = vec![RECT::default(); max_dirty];
        let mut dirty_bytes_req = 0u32;
        if unsafe {
            dupl.GetFrameDirtyRects(
                (dirty_buf.len() * std::mem::size_of::<RECT>()) as u32,
                dirty_buf.as_mut_ptr(),
                &mut dirty_bytes_req,
            )
        }
        .is_ok()
        {
            dirty_count = Some(dirty_bytes_req as usize / std::mem::size_of::<RECT>());
        }
        (dirty_count, move_count)
    }

    pub fn capture_dxgi_display(
        disp: &DisplayInfo,
        timeout_ms: u64,
    ) -> Result<(CapturedFrame, CaptureBackendMeta), String> {
        let t_init = Instant::now();
        let factory: IDXGIFactory1 = unsafe { CreateDXGIFactory1() }
            .map_err(|e| format!("CreateDXGIFactory1 failed: {e}"))?;

        let mut matched: Option<(IDXGIAdapter1, IDXGIOutput1)> = None;
        let mut aidx = 0u32;
        loop {
            let adapter = match unsafe { factory.EnumAdapters1(aidx) } {
                Ok(a) => a,
                Err(e) if e.code() == DXGI_ERROR_NOT_FOUND => break,
                Err(e) => return Err(format!("EnumAdapters1 failed: {e}")),
            };
            let mut oidx = 0u32;
            loop {
                let output = match unsafe { adapter.EnumOutputs(oidx) } {
                    Ok(o) => o,
                    Err(e) if e.code() == DXGI_ERROR_NOT_FOUND => break,
                    Err(e) => return Err(format!("EnumOutputs failed: {e}")),
                };
                if let Ok(desc) = unsafe { output.GetDesc() } {
                    let r = desc.DesktopCoordinates;
                    if r.left == disp.bounds_px.x
                        && r.top == disp.bounds_px.y
                        && (r.right - r.left) as u32 == disp.bounds_px.width
                        && (r.bottom - r.top) as u32 == disp.bounds_px.height
                    {
                        let output1: IDXGIOutput1 = output
                            .cast()
                            .map_err(|e| format!("IDXGIOutput1 cast failed: {e}"))?;
                        matched = Some((adapter, output1));
                        break;
                    }
                }
                oidx += 1;
            }
            if matched.is_some() {
                break;
            }
            aidx += 1;
        }

        let (adapter, output1) = matched.ok_or_else(|| {
            format!(
                "dxgi_output_not_found: no DXGI output matches display '{}' bounds ({},{} {}x{})",
                disp.id, disp.bounds_px.x, disp.bounds_px.y, disp.bounds_px.width, disp.bounds_px.height
            )
        })?;

        let (device, context) = create_d3d11_device_for_adapter(&adapter)?;
        let dupl = unsafe { output1.DuplicateOutput(&device) }
            .map_err(|e| format!("IDXGIOutput1::DuplicateOutput failed: {e}"))?;
        let init_ms = t_init.elapsed().as_millis() as u64;

        let t_acquire = Instant::now();
        let deadline = Duration::from_millis(timeout_ms);
        let mut frame_info = DXGI_OUTDUPL_FRAME_INFO::default();
        let mut resource: Option<IDXGIResource> = None;

        let mut attempts = 0u32;
        loop {
            attempts += 1;
            let elapsed = t_acquire.elapsed();
            if elapsed >= deadline {
                return Err(format!(
                    "dxgi_capture_timeout: no desktop frame acquired within {timeout_ms}ms"
                ));
            }
            let rem_ms = (deadline - elapsed).as_millis().clamp(1, u32::MAX as u128) as u32;
            match unsafe { dupl.AcquireNextFrame(rem_ms, &mut frame_info, &mut resource) } {
                Ok(()) => {
                    let fresh = frame_info.LastPresentTime != 0 || frame_info.AccumulatedFrames > 0;
                    if fresh || attempts >= 3 || t_acquire.elapsed() >= deadline {
                        break;
                    }
                    resource = None;
                    let _ = unsafe { dupl.ReleaseFrame() };
                    std::thread::sleep(Duration::from_millis(16));
                }
                Err(e) if e.code() == DXGI_ERROR_WAIT_TIMEOUT => {
                    return Err(format!(
                        "dxgi_capture_timeout: AcquireNextFrame timed out after {timeout_ms}ms (desktop static with no new present)"
                    ));
                }
                Err(e) if e.code() == DXGI_ERROR_ACCESS_LOST => {
                    return Err(
                        "dxgi_access_lost: desktop switch or mode change invalidated duplication"
                            .into(),
                    );
                }
                Err(e) => return Err(format!("AcquireNextFrame failed: {e}")),
            }
        }
        let acquire_ms = t_acquire.elapsed().as_millis() as u64;

        let t_readback = Instant::now();
        let (dirty_rects_count, move_rects_count) =
            query_dxgi_dirty_move_counts(&dupl, frame_info.TotalMetadataBufferSize);
        let res_tex = resource.ok_or_else(|| {
            let _ = unsafe { dupl.ReleaseFrame() };
            "AcquireNextFrame succeeded but returned null resource".to_string()
        })?;
        let tex: ID3D11Texture2D = res_tex.cast().map_err(|e| {
            let _ = unsafe { dupl.ReleaseFrame() };
            format!("IDXGIResource -> ID3D11Texture2D cast failed: {e}")
        })?;
        let readback_res = readback_texture_bgra(&device, &context, &tex);
        let _ = unsafe { dupl.ReleaseFrame() };
        let (image, pixel_format, row_pitch, hdr_detected) = readback_res?;
        let readback_ms = t_readback.elapsed().as_millis() as u64;

        let fresh = frame_info.LastPresentTime != 0 || frame_info.AccumulatedFrames > 0;
        Ok((
            CapturedFrame {
                image,
                target_bounds_px: disp.bounds_px.clone(),
                dpi_x: disp.dpi_x,
                dpi_y: disp.dpi_y,
                scale_factor: disp.scale_factor,
                display_id: Some(disp.id.clone()),
                hwnd: None,
                window_geometry: None,
            },
            CaptureBackendMeta {
                requested_backend: CaptureBackendKind::Dxgi.as_str(),
                actual_backend: CaptureBackendKind::Dxgi.as_str(),
                fallback_used: false,
                fallback_reason: None,
                init_ms,
                acquire_ms,
                readback_ms,
                pixel_format,
                row_pitch_bytes: Some(row_pitch),
                hdr_detected,
                frame_fresh: Some(fresh),
                dirty_rects_count,
                move_rects_count,
                capture_indicator_bypassed: false,
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::MockGuiBackend;

    #[test]
    fn parse_capture_backend_defaults_and_rejects_invalid() {
        let def = parse_capture_backend_request(&json!({})).unwrap();
        assert_eq!(def.backend, CaptureBackendKind::Gdi);
        assert!(!def.allow_fallback);
        assert_eq!(def.timeout_ms, DEFAULT_CAPTURE_TIMEOUT_MS);

        let wgc = parse_capture_backend_request(&json!({
            "capture_backend": "wgc",
            "allow_fallback": true,
            "capture_timeout_ms": 800
        }))
        .unwrap();
        assert_eq!(wgc.backend, CaptureBackendKind::Wgc);
        assert!(wgc.allow_fallback);
        assert_eq!(wgc.timeout_ms, 800);

        let err = parse_capture_backend_request(&json!({"capture_backend": "vulkan"})).unwrap_err();
        assert!(err.contains("unsupported capture_backend"));

        let err_to =
            parse_capture_backend_request(&json!({"capture_timeout_ms": 10})).unwrap_err();
        assert!(err_to.contains("capture_timeout_ms must be within"));
    }

    #[test]
    fn dxgi_rejects_window_and_desktop_targets() {
        let mock = MockGuiBackend;
        let req = CaptureBackendRequest {
            backend: CaptureBackendKind::Dxgi,
            allow_fallback: true,
            timeout_ms: 1000,
        };
        let err_win = capture_window_with_backend(&mock, 1001, req).err().unwrap();
        assert!(err_win.contains("dxgi_display_only"));

        let err_desk = capture_desktop_with_backend(&mock, None, req).err().unwrap();
        assert!(err_desk.contains("dxgi_display_only"));

        let wgc_desk = CaptureBackendRequest {
            backend: CaptureBackendKind::Wgc,
            allow_fallback: true,
            timeout_ms: 1000,
        };
        let err_wgc_desk = capture_desktop_with_backend(&mock, None, wgc_desk).err().unwrap();
        assert!(err_wgc_desk.contains("wgc_desktop_unsupported"));
    }

    #[test]
    fn bgra_pitched_to_rgb_respects_row_pitch_padding() {
        let buf: Vec<u8> = vec![
            10, 20, 30, 255, 40, 50, 60, 255, 99, 99, 99, 99,
            70, 80, 90, 255, 100, 110, 120, 255, 88, 88, 88, 88,
        ];
        let img = bgra_pitched_to_rgb(&buf, 2, 2, 12).unwrap();
        assert_eq!(img.width, 2);
        assert_eq!(img.height, 2);
        assert_eq!(img.rgb, vec![30, 20, 10, 60, 50, 40, 90, 80, 70, 120, 110, 100]);

        let err = bgra_pitched_to_rgb(&buf, 2, 2, 4).unwrap_err();
        assert!(err.contains("invalid surface row_pitch"));
    }

    #[test]
    fn list_capture_backends_reports_honest_capabilities() {
        let v = handle_list_capture_backends().unwrap();
        assert_eq!(v["default_backend"], "gdi");
        assert_eq!(v["capture_indicator_bypass_disabled"], true);
        assert_eq!(v["window_desktop_fallback_disabled"], true);
        assert_eq!(v["backends"].as_array().unwrap().len(), 4);
    }

    #[test]
    fn allow_fallback_respects_flag_and_preserves_same_target_scope() {
        let mock = MockGuiBackend;
        let req_wgc = CaptureBackendRequest {
            backend: CaptureBackendKind::Wgc,
            allow_fallback: false,
            timeout_ms: 1000,
        };
        let (frame, meta) = capture_window_with_backend(&mock, 1001, req_wgc).unwrap();
        assert_eq!(meta.requested_backend, "wgc");
        assert_eq!(meta.actual_backend, "wgc_mock");
        assert!(!meta.fallback_used);
        assert_eq!(frame.target_bounds_px.x, 100);
        assert_eq!(frame.target_bounds_px.y, 120);

        let req_fb = CaptureBackendRequest {
            backend: CaptureBackendKind::Wgc,
            allow_fallback: true,
            timeout_ms: 1000,
        };
        // Even with allow_fallback=true, an invalid/non-existent HWND fails closed (never falls back to desktop).
        let err_missing = capture_window_with_backend(&mock, 999_999, req_fb)
            .err()
            .unwrap();
        assert!(err_missing.contains("not found") || err_missing.contains("999999"));

        // Even with allow_fallback=true, DXGI on window target is rejected upfront (no fallback).
        let req_dxgi_fb = CaptureBackendRequest {
            backend: CaptureBackendKind::Dxgi,
            allow_fallback: true,
            timeout_ms: 1000,
        };
        let err_dxgi = capture_window_with_backend(&mock, 1001, req_dxgi_fb)
            .err()
            .unwrap();
        assert!(err_dxgi.contains("dxgi_display_only"));
    }
    #[cfg(windows)]
    #[test]
    #[ignore = "Manual STEP-52A repeated in-process capture benchmark on windows-stage"]
    fn bench_step52a_repeated_capture_backends() {
        use crate::codec::encode_jpeg;
        use crate::win32::RealWindowsBackend;

        fn pct(sorted: &[f64], p: f64) -> f64 {
            if sorted.is_empty() {
                return 0.0;
            }
            let idx = ((p / 100.0) * (sorted.len().saturating_sub(1) as f64)).round() as usize;
            sorted[idx.min(sorted.len() - 1)]
        }

        fn summarize(samples: &[serde_json::Value]) -> serde_json::Value {
            let mut totals: Vec<f64> = samples
                .iter()
                .filter_map(|s| s["total_ms"].as_f64())
                .collect();
            let mut inits: Vec<f64> = samples
                .iter()
                .filter_map(|s| s["init_ms"].as_f64())
                .collect();
            let mut acqs: Vec<f64> = samples
                .iter()
                .filter_map(|s| s["acquire_ms"].as_f64())
                .collect();
            let mut rbs: Vec<f64> = samples
                .iter()
                .filter_map(|s| s["readback_ms"].as_f64())
                .collect();
            let mut encs: Vec<f64> = samples
                .iter()
                .filter_map(|s| s["encode_ms"].as_f64())
                .collect();
            totals.sort_by(|a, b| a.total_cmp(b));
            inits.sort_by(|a, b| a.total_cmp(b));
            acqs.sort_by(|a, b| a.total_cmp(b));
            rbs.sort_by(|a, b| a.total_cmp(b));
            encs.sort_by(|a, b| a.total_cmp(b));
            let last = samples.last().cloned().unwrap_or(json!({}));
            json!({
                "n": samples.len(),
                "init_p50_ms": (pct(&inits, 50.0) * 100.0).round() / 100.0,
                "acquire_p50_ms": (pct(&acqs, 50.0) * 100.0).round() / 100.0,
                "readback_p50_ms": (pct(&rbs, 50.0) * 100.0).round() / 100.0,
                "encode_p50_ms": (pct(&encs, 50.0) * 100.0).round() / 100.0,
                "total_p50_ms": (pct(&totals, 50.0) * 100.0).round() / 100.0,
                "total_p95_ms": (pct(&totals, 95.0) * 100.0).round() / 100.0,
                "encoded_bytes": last["encoded_bytes"],
                "chunks": last["chunks"],
                "width": last["width"],
                "height": last["height"],
                "dirty_rects": last["dirty_rects"],
                "move_rects": last["move_rects"],
                "frame_fresh": last["frame_fresh"],
                "hdr_detected": last["hdr_detected"],
                "row_pitch_bytes": last["row_pitch_bytes"],
            })
        }

        let backend = RealWindowsBackend;
        let n: usize = std::env::var("SMH_BENCH_N")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(9);
        let mut results = serde_json::Map::new();

        // Display benchmarks on DISPLAY2 (primary, 120 DPI) and DISPLAY1 (negative origin, 96 DPI)
        let displays = backend.list_displays().expect("list_displays");
        for disp in &displays {
            for kind in [
                CaptureBackendKind::Gdi,
                CaptureBackendKind::GdiDibSection,
                CaptureBackendKind::Wgc,
                CaptureBackendKind::Dxgi,
            ] {
                let mut samples = Vec::new();
                let mut errors = Vec::new();
                for _ in 0..n {
                    let t0 = Instant::now();
                    let req = CaptureBackendRequest {
                        backend: kind,
                        allow_fallback: false,
                        timeout_ms: 2000,
                    };
                    match capture_display_with_backend(&backend, &disp.id, None, req) {
                        Ok((frame, _direct, meta)) => {
                            let t_enc = Instant::now();
                            let enc = encode_jpeg(&frame.image, 80)
                            .expect("encode");
                            let enc_ms = t_enc.elapsed().as_secs_f64() * 1000.0;
                            let total_ms = t0.elapsed().as_secs_f64() * 1000.0;
                            let chunks = enc.len().div_ceil(32 * 1024);
                            samples.push(json!({
                                "init_ms": meta.init_ms as f64,
                                "acquire_ms": meta.acquire_ms as f64,
                                "readback_ms": meta.readback_ms as f64,
                                "encode_ms": enc_ms,
                                "total_ms": total_ms,
                                "encoded_bytes": enc.len(),
                                "chunks": chunks,
                                "width": frame.image.width,
                                "height": frame.image.height,
                                "dirty_rects": meta.dirty_rects_count,
                                "move_rects": meta.move_rects_count,
                                "frame_fresh": meta.frame_fresh,
                                "hdr_detected": meta.hdr_detected,
                                "row_pitch_bytes": meta.row_pitch_bytes,
                            }));
                        }
                        Err(e) => errors.push(e),
                    }
                }
                let key = format!("display:{}:{}", disp.id, kind.as_str());
                results.insert(
                    key,
                    json!({
                        "origin_x": disp.bounds_px.x,
                        "dpi_scale": disp.scale_factor,
                        "summary": summarize(&samples),
                        "errors": errors,
                    }),
                );
            }
        }

        // Window benchmark if SMH_BENCH_HWND is provided
        if let Ok(hwnd_str) = std::env::var("SMH_BENCH_HWND") {
            if let Ok(hwnd) = hwnd_str.parse::<u64>() {
                for kind in [
                    CaptureBackendKind::Gdi,
                    CaptureBackendKind::GdiDibSection,
                    CaptureBackendKind::Wgc,
                ] {
                    let mut samples = Vec::new();
                    let mut errors = Vec::new();
                    for _ in 0..n {
                        let t0 = Instant::now();
                        let req = CaptureBackendRequest {
                            backend: kind,
                            allow_fallback: false,
                            timeout_ms: 2000,
                        };
                        match capture_window_with_backend(&backend, hwnd, req) {
                            Ok((frame, meta)) => {
                                let t_enc = Instant::now();
                                let enc = encode_jpeg(&frame.image, 80)
                                .expect("encode");
                                let enc_ms = t_enc.elapsed().as_secs_f64() * 1000.0;
                                let total_ms = t0.elapsed().as_secs_f64() * 1000.0;
                                let chunks = enc.len().div_ceil(32 * 1024);
                                samples.push(json!({
                                    "init_ms": meta.init_ms as f64,
                                    "acquire_ms": meta.acquire_ms as f64,
                                    "readback_ms": meta.readback_ms as f64,
                                    "encode_ms": enc_ms,
                                    "total_ms": total_ms,
                                    "encoded_bytes": enc.len(),
                                    "chunks": chunks,
                                    "width": frame.image.width,
                                    "height": frame.image.height,
                                    "frame_fresh": meta.frame_fresh,
                                    "hdr_detected": meta.hdr_detected,
                                    "row_pitch_bytes": meta.row_pitch_bytes,
                                }));
                            }
                            Err(e) => errors.push(e),
                        }
                    }
                    let key = format!("window:{}:{}", hwnd, kind.as_str());
                    results.insert(
                        key,
                        json!({
                            "summary": summarize(&samples),
                            "errors": errors,
                        }),
                    );
                }
            }
        }

        println!("BENCH_REPEATED_JSON={}", serde_json::to_string(&results).unwrap());
    }

    #[test]
    fn step56a_gdi_and_wgc_geometry_dpi_and_negative_origin_regressions() {
        use crate::win32::{
            ensure_verified_physical_mapping, resolve_gdi_window_geometry,
            resolve_wgc_window_geometry, CapturedFrame, RectPx, WindowDpiAwareness,
        };

        // 1) PMV2 framed window on negative-origin monitor
        let win_rect = RectPx { x: -1500, y: -200, width: 418, height: 272 };
        let dwm_rect = RectPx { x: -1492, y: -200, width: 402, height: 264 };

        let (gdi_bounds, gdi_meta) = resolve_gdi_window_geometry(
            &win_rect, Some(&dwm_rect), 418, 272, 120, 120, WindowDpiAwareness::PerMonitorAware,
        );
        assert_eq!(gdi_bounds, win_rect);
        assert_eq!(gdi_meta.bitmap_origin_source, "get_window_rect");
        assert_eq!(gdi_meta.coordinate_mapping_status, "verified");
        assert!(gdi_meta.coordinate_mapping_reliable);
        assert!(!gdi_meta.dpi_virtualized);
        assert_eq!(gdi_meta.dwm_extended_frame_bounds_px, Some(dwm_rect.clone()));
        assert!(gdi_meta.recommended_backend.is_none());

        let (wgc_bounds, wgc_meta) = resolve_wgc_window_geometry(
            &win_rect, Some(&dwm_rect), 402, 264, 120, 120, WindowDpiAwareness::PerMonitorAware,
        );
        assert_eq!(wgc_bounds, dwm_rect);
        assert_eq!(wgc_meta.bitmap_origin_source, "dwm_extended_frame_bounds");
        assert_eq!(wgc_meta.coordinate_mapping_status, "verified");
        assert!(wgc_meta.coordinate_mapping_reliable);

        // 2) DPI-unaware window on 120 DPI display
        let un_win = RectPx { x: 100, y: 100, width: 420, height: 274 };
        let un_dwm = RectPx { x: 109, y: 100, width: 402, height: 264 };
        let (un_gdi_bounds, un_gdi_meta) = resolve_gdi_window_geometry(
            &un_win, Some(&un_dwm), 420, 274, 96, 120, WindowDpiAwareness::Unaware,
        );
        assert_eq!(un_gdi_bounds, un_win);
        assert!(un_gdi_meta.dpi_virtualized);
        assert_eq!(un_gdi_meta.coordinate_mapping_status, "uncertain_dpi_virtualized_gdi");
        assert!(!un_gdi_meta.coordinate_mapping_reliable);
        assert_eq!(un_gdi_meta.recommended_backend, Some("wgc"));

        let un_gdi_frame = CapturedFrame {
            image: RawRgbImage { width: 420, height: 274, rgb: vec![0; 420 * 274 * 3] },
            target_bounds_px: un_gdi_bounds,
            dpi_x: 96,
            dpi_y: 96,
            scale_factor: 1.0,
            display_id: Some("DISPLAY2".into()),
            hwnd: Some(999),
            window_geometry: Some(un_gdi_meta),
        };
        let err = ensure_verified_physical_mapping(&un_gdi_frame, "capture_screen crop").unwrap_err();
        assert!(err.contains("physical_coordinate_mapping_unsupported"));
        assert!(err.contains("capture_backend='wgc'"));

        let (un_wgc_bounds, un_wgc_meta) = resolve_wgc_window_geometry(
            &un_win, Some(&un_dwm), 402, 265, 96, 120, WindowDpiAwareness::Unaware,
        );
        assert_eq!(un_wgc_bounds, RectPx { x: 109, y: 100, width: 402, height: 265 });
        assert_eq!(un_wgc_meta.bitmap_origin_source, "dwm_extended_frame_bounds");
        assert_eq!(un_wgc_meta.coordinate_mapping_status, "verified");
        assert!(un_wgc_meta.coordinate_mapping_reliable);

        // 3) WGC unexpected size mismatch fails closed
        let (_bad_bounds, bad_meta) = resolve_wgc_window_geometry(
            &win_rect, Some(&dwm_rect), 300, 150, 120, 120, WindowDpiAwareness::PerMonitorAware,
        );
        assert_eq!(bad_meta.bitmap_origin_source, "unverified_size_mismatch");
        assert_eq!(bad_meta.coordinate_mapping_status, "uncertain_size_mismatch");
        assert!(!bad_meta.coordinate_mapping_reliable);
    }

    #[test]
    fn step56a_rejects_ambiguous_backend_alias_and_exposes_fidelity_guidance() {
        let err = parse_capture_backend_request(&json!({"backend": "wgc"})).unwrap_err();
        assert!(err.contains("unsupported parameter 'backend'"));
        assert!(err.contains("capture_backend"));

        let err2 = parse_capture_backend_request(&json!({"backend": "gdi", "capture_backend": "wgc"})).unwrap_err();
        assert!(err2.contains("unsupported parameter 'backend'"));

        let list = handle_list_capture_backends().unwrap();
        assert_eq!(list["default_backend"], "gdi");
        assert_eq!(list["request_parameter"], "capture_backend");
        assert_eq!(list["rejected_aliases"][0], "backend");
        assert!(list["fidelity_guidance"]["default_policy"].as_str().is_some());
        assert!(list["fidelity_guidance"]["gdi_caveats"].as_str().is_some());
        assert!(list["fidelity_guidance"]["wgc_caveats"].as_str().is_some());
    }

    #[test]
    fn step56a_capture_screen_and_ocr_fail_closed_on_dpi_virtualized_gdi_crop() {
        use crate::win32::{
            resolve_gdi_window_geometry, CapturedFrame, DisplayInfo, GuiBackend, RectPx,
            WindowDpiAwareness, WindowInfo,
        };

        struct VirtualizedGdiMock;
        impl GuiBackend for VirtualizedGdiMock {
            fn backend_kind(&self) -> &'static str { "mock_synthetic" }
            fn list_displays(&self) -> Result<Vec<DisplayInfo>, String> { Ok(vec![]) }
            fn list_windows(&self) -> Result<Vec<WindowInfo>, String> {
                Ok(vec![WindowInfo {
                    hwnd: 7777,
                    title: "Legacy App".into(),
                    class_name: "LegacyClass".into(),
                    pid: 4242,
                    display_id: Some("DISPLAY2".into()),
                    bounds_px: RectPx { x: 100, y: 100, width: 420, height: 274 },
                    dpi: 96,
                    scale_factor: 1.0,
                    is_minimized: false,
                    is_visible: true,
                }])
            }
            fn capture_display(&self, _: &str) -> Result<CapturedFrame, String> { Err("unused".into()) }
            fn capture_desktop(&self) -> Result<CapturedFrame, String> { Err("unused".into()) }
            fn capture_window(&self, hwnd: u64) -> Result<CapturedFrame, String> {
                let win_rect = RectPx { x: 100, y: 100, width: 420, height: 274 };
                let dwm_rect = RectPx { x: 109, y: 100, width: 402, height: 264 };
                let (tb, geom) = resolve_gdi_window_geometry(
                    &win_rect, Some(&dwm_rect), 420, 274, 96, 120, WindowDpiAwareness::Unaware,
                );
                Ok(CapturedFrame {
                    image: RawRgbImage { width: 420, height: 274, rgb: vec![0; 420 * 274 * 3] },
                    target_bounds_px: tb,
                    dpi_x: 96,
                    dpi_y: 96,
                    scale_factor: 1.0,
                    display_id: Some("DISPLAY2".into()),
                    hwnd: Some(hwnd),
                    window_geometry: Some(geom),
                })
            }
            fn inspect_window_text(&self, _: u64, _: &crate::uia::InspectWindowOptions) -> Result<crate::uia::WindowTextInspection, String> { Err("unused".into()) }
            fn verify_control_value(&self, _: u64, _: &crate::uia::VerifyControlValueRequest) -> Result<crate::uia::ControlValueVerification, String> { Err("unused".into()) }
            fn inspect_control_state(&self, _: u64, _: &crate::uia::InspectControlStateRequest) -> Result<crate::uia::ControlStateInspection, String> { Err("unused".into()) }
        }

        let dir = std::env::temp_dir().join(format!("smh_step56a_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let mock = VirtualizedGdiMock;

        let uncropped = crate::handle_capture(
            &mock,
            &json!({"target_type": "window", "hwnd": 7777}),
            Some(&dir),
        ).unwrap();
        assert_eq!(uncropped["coordinate_mapping"]["reliable"], false);
        assert_eq!(uncropped["coordinate_mapping"]["status"], "uncertain_dpi_virtualized_gdi");
        assert_eq!(uncropped["coordinate_mapping"]["recommended_backend"], "wgc");
        assert_eq!(uncropped["window_geometry"]["dpi_virtualized"], true);

        let crop_err = crate::handle_capture(
            &mock,
            &json!({
                "target_type": "window",
                "hwnd": 7777,
                "crop_rect_px": {"x": 120, "y": 120, "width": 80, "height": 40}
            }),
            Some(&dir),
        ).unwrap_err();
        assert!(crop_err.contains("physical_coordinate_mapping_unsupported"));
        assert!(crop_err.contains("capture_backend='wgc'"));

        let ocr_err = crate::ocr::handle_ocr_read(
            &mock,
            &json!({"target_type": "window", "hwnd": 7777, "expected_pid": 4242}),
            Some(&dir),
        ).unwrap_err();
        assert!(ocr_err.contains("physical_coordinate_mapping_unsupported"));
        assert!(ocr_err.contains("capture_backend='wgc'"));

        let el_err = crate::step50c::handle_capture_element(
            &mock,
            &json!({"hwnd": 7777, "expected_pid": 4242, "backend": "wgc"}),
            Some(&dir),
        ).unwrap_err();
        assert!(el_err.contains("unsupported parameter 'backend'"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[allow(clippy::upper_case_acronyms)]
    #[test]
    fn step56a_native_nonactivating_fixture_gdi_vs_wgc_geometry() {
        use std::ffi::c_void;
        use std::ptr;

        type HWND = *mut c_void;
        type HINSTANCE = *mut c_void;
        type DWORD = u32;
        type BOOL = i32;

        #[link(name = "user32")]
        extern "system" {
            fn CreateWindowExW(
                ex: DWORD,
                cls: *const u16,
                title: *const u16,
                style: DWORD,
                x: i32,
                y: i32,
                w: i32,
                h: i32,
                parent: HWND,
                menu: *mut c_void,
                inst: HINSTANCE,
                param: *mut c_void,
            ) -> HWND;
            fn ShowWindow(hwnd: HWND, cmd: i32) -> BOOL;
            fn UpdateWindow(hwnd: HWND) -> BOOL;
            fn DestroyWindow(hwnd: HWND) -> BOOL;
        }

        let cls_w: Vec<u16> = "STATIC".encode_utf16().chain(std::iter::once(0)).collect();
        let title_w: Vec<u16> = "SMH-STEP56A-Fixture"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let hwnd = unsafe {
            CreateWindowExW(
                0x0800_0000, // WS_EX_NOACTIVATE
                cls_w.as_ptr(),
                title_w.as_ptr(),
                0x00CF_0000, // WS_OVERLAPPEDWINDOW
                160,
                160,
                360,
                220,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        assert!(!hwnd.is_null(), "CreateWindowExW failed");

        struct Guard(HWND);
        impl Drop for Guard {
            fn drop(&mut self) {
                unsafe {
                    if !self.0.is_null() {
                        let _ = DestroyWindow(self.0);
                    }
                }
            }
        }
        let _guard = Guard(hwnd);

        unsafe {
            ShowWindow(hwnd, 4); // SW_SHOWNOACTIVATE
            UpdateWindow(hwnd);
        }
        std::thread::sleep(std::time::Duration::from_millis(40));

        let backend = crate::win32::RealWindowsBackend;
        let hwnd_u64 = hwnd as usize as u64;

        let (gdi_frame, _) = capture_window_with_backend(
            &backend,
            hwnd_u64,
            CaptureBackendRequest {
                backend: CaptureBackendKind::Gdi,
                allow_fallback: false,
                timeout_ms: DEFAULT_CAPTURE_TIMEOUT_MS,
            },
        )
        .expect("GDI capture of self-owned fixture should succeed");
        let gdi_geom = gdi_frame
            .window_geometry
            .as_ref()
            .expect("GDI window_geometry");
        assert_eq!(gdi_frame.image.width, gdi_geom.window_rect_px.width);
        assert_eq!(gdi_frame.image.height, gdi_geom.window_rect_px.height);
        assert_eq!(gdi_frame.target_bounds_px, gdi_geom.window_rect_px);
        assert_eq!(gdi_geom.bitmap_origin_source, "get_window_rect");

        let (dib_frame, _) = capture_window_with_backend(
            &backend,
            hwnd_u64,
            CaptureBackendRequest {
                backend: CaptureBackendKind::GdiDibSection,
                allow_fallback: false,
                timeout_ms: DEFAULT_CAPTURE_TIMEOUT_MS,
            },
        )
        .expect("DIBSection capture of self-owned fixture should succeed");
        let dib_geom = dib_frame
            .window_geometry
            .as_ref()
            .expect("DIBSection window_geometry");
        assert_eq!(dib_frame.image.width, dib_geom.window_rect_px.width);
        assert_eq!(dib_frame.image.height, dib_geom.window_rect_px.height);
        assert_eq!(dib_frame.target_bounds_px, dib_geom.window_rect_px);
        assert_eq!(dib_geom.bitmap_origin_source, "get_window_rect");

        // Verify live DWMWA_EXTENDED_FRAME_BOUNDS inset is recorded without shifting GDI PrintWindow origin.
        if let Some(ref dwm) = gdi_geom.dwm_extended_frame_bounds_px {
            assert!(dwm.width <= gdi_geom.window_rect_px.width);
            assert!(dwm.height <= gdi_geom.window_rect_px.height);
            assert!(dwm.x >= gdi_geom.window_rect_px.x);
            assert!(dwm.y >= gdi_geom.window_rect_px.y);
            // Cross-check WGC geometry reconciliation against this live fixture's exact rects.
            let (wgc_bounds, wgc_geom) = crate::win32::resolve_wgc_window_geometry(
                &gdi_geom.window_rect_px,
                Some(dwm),
                dwm.width,
                dwm.height,
                gdi_geom.window_dpi,
                gdi_geom.monitor_dpi,
                gdi_geom.dpi_awareness,
            );
            assert_eq!(wgc_bounds, *dwm);
            assert_eq!(wgc_geom.bitmap_origin_source, "dwm_extended_frame_bounds");
            assert_eq!(wgc_geom.coordinate_mapping_status, "verified");
            assert!(wgc_geom.coordinate_mapping_reliable);
        }
    }
}
