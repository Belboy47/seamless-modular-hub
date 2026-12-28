//! STEP-51: Caller-requested local-only OCR (`list_ocr_languages`, `ocr_read`)
//! backed by Windows built-in `Windows.Media.Ocr` (WinRT COM FFI, zero new crates).
//!
//! Policy:
//! - UIA remains primary; OCR is caller-requested only for inaccessible/painted text.
//! - Zero cloud calls, zero continuous capture/watchers, no implicit desktop fallback.
//! - Never invents confidence/accuracy scores (`Windows.Media.Ocr` provides none) and
//!   never claims OCR output is exact draft verification (`not_for_exact_draft_verification: true`).

use crate::codec::RawRgbImage;
use crate::step50c::{
    clamp_padded_element_crop, parse_target_hwnd_pid, verify_capture_target_identity_and_geometry,
    HARD_CAPTURE_PADDING_PX,
};
use crate::uia::{self, InspectControlStateRequest};
use crate::win32::{validate_capture_bounds, GuiBackend, RectPx};
use crate::{parse_optional_crop_rect, parse_selector_or_element_ref, translate_crop_rect_to_target};
use serde::Serialize;
use serde_json::{json, Value};
use smh_windows_uia_patterns::snapshots::query_process_creation_time_100ns;
use std::fs;
use std::io::Cursor;
use std::path::Path;
use std::time::Instant;

pub const DEFAULT_OCR_MAX_CHARS: usize = 8_000;
pub const HARD_OCR_MAX_CHARS: usize = 24_000;
pub const DEFAULT_OCR_MAX_LINES: usize = 200;
pub const HARD_OCR_MAX_LINES: usize = 500;
pub const DEFAULT_OCR_MAX_WORDS: usize = 2_000;
pub const HARD_OCR_MAX_WORDS: usize = 5_000;
pub const DEFAULT_OCR_TIMEOUT_MS: u64 = 5_000;
pub const MIN_OCR_TIMEOUT_MS: u64 = 200;
pub const HARD_OCR_TIMEOUT_MS: u64 = 10_000;
pub const HARD_OCR_DIMENSION_PX: u32 = 4_096;
pub const HARD_OCR_ARTIFACT_BYTES: usize = 8 * 1024 * 1024;
pub const HARD_OCR_PREPROCESS_SCALE_MIN: f64 = 1.0;
pub const HARD_OCR_PREPROCESS_SCALE_MAX: f64 = 3.0;
pub const HARD_OCR_PREPROCESS_PADDING_PX: u32 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OcrBorderMode { Corner, White, Black }

impl OcrBorderMode {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "corner" => Ok(Self::Corner),
            "white" => Ok(Self::White),
            "black" => Ok(Self::Black),
            other => Err(format!("unsupported preprocess_border '{other}' (expected 'corner', 'white', or 'black')")),
        }
    }
    fn as_str(self) -> &'static str {
        match self { Self::Corner => "corner", Self::White => "white", Self::Black => "black" }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct OcrPreprocessConfig {
    pub scale: f64,
    pub padding_px: u32,
    pub border: OcrBorderMode,
}
impl Default for OcrPreprocessConfig {
    fn default() -> Self { Self { scale: 1.0, padding_px: 0, border: OcrBorderMode::Corner } }
}
impl OcrPreprocessConfig {
    pub fn is_active(&self) -> bool { self.scale > 1.0 || self.padding_px > 0 }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct OcrPreprocessTransform {
    pub pad_px: f64,
    pub up_x: f64,
    pub up_y: f64,
    pub scaled_w: f64,
    pub scaled_h: f64,
}

pub(crate) fn unmap_preprocessed_rect(rect: &RectF, tf: &OcrPreprocessTransform) -> RectF {
    let x0 = ((rect.x as f64) - tf.pad_px).clamp(0.0, tf.scaled_w);
    let y0 = ((rect.y as f64) - tf.pad_px).clamp(0.0, tf.scaled_h);
    let x1 = (((rect.x + rect.width.max(0.0)) as f64) - tf.pad_px).clamp(0.0, tf.scaled_w);
    let y1 = (((rect.y + rect.height.max(0.0)) as f64) - tf.pad_px).clamp(0.0, tf.scaled_h);
    let ux = if tf.up_x.is_finite() && tf.up_x > 0.0 { tf.up_x } else { 1.0 };
    let uy = if tf.up_y.is_finite() && tf.up_y > 0.0 { tf.up_y } else { 1.0 };
    RectF {
        x: (x0 / ux) as f32,
        y: (y0 / uy) as f32,
        width: ((x1 - x0).max(0.0) / ux) as f32,
        height: ((y1 - y0).max(0.0) / uy) as f32,
    }
}

pub(crate) fn parse_ocr_preprocess_config(args: &Value) -> Result<OcrPreprocessConfig, String> {
    let scale = match args.get("preprocess_scale") {
        None | Some(Value::Null) => 1.0,
        Some(v) => {
            let s = v.as_f64().ok_or("preprocess_scale must be a finite number in 1.0..=3.0")?;
            if !s.is_finite() || !(HARD_OCR_PREPROCESS_SCALE_MIN..=HARD_OCR_PREPROCESS_SCALE_MAX).contains(&s) {
                return Err(format!("preprocess_scale must be within {HARD_OCR_PREPROCESS_SCALE_MIN}..={HARD_OCR_PREPROCESS_SCALE_MAX}"));
            }
            s
        }
    };
    let padding_px = match args.get("preprocess_padding_px") {
        None | Some(Value::Null) => 0u32,
        Some(v) => {
            let p = v.as_u64().ok_or("preprocess_padding_px must be an integer in 0..=64")?;
            if p > HARD_OCR_PREPROCESS_PADDING_PX as u64 {
                return Err(format!("preprocess_padding_px must be within 0..={HARD_OCR_PREPROCESS_PADDING_PX}"));
            }
            p as u32
        }
    };
    let border = match args.get("preprocess_border") {
        None | Some(Value::Null) => OcrBorderMode::Corner,
        Some(Value::String(s)) => OcrBorderMode::parse(s)?,
        _ => return Err("preprocess_border must be a string ('corner', 'white', or 'black')".into()),
    };
    Ok(OcrPreprocessConfig { scale, padding_px, border })
}

pub(crate) fn apply_ocr_preprocess(
    img: RawRgbImage,
    cfg: OcrPreprocessConfig,
    filter: crate::codec::ResizeFilter,
    max_dim: u32,
) -> Result<(RawRgbImage, Option<OcrPreprocessTransform>), String> {
    if !cfg.is_active() { return Ok((img, None)); }
    let (pre_w, pre_h) = (img.width, img.height);
    let scaled_w = if cfg.scale > 1.0 { ((pre_w as f64) * cfg.scale).round().max(1.0) as u32 } else { pre_w };
    let scaled_h = if cfg.scale > 1.0 { ((pre_h as f64) * cfg.scale).round().max(1.0) as u32 } else { pre_h };
    let pad2 = cfg.padding_px.checked_mul(2).ok_or_else(|| "preprocess_padding_px overflow".to_string())?;
    let final_w = scaled_w.checked_add(pad2).ok_or_else(|| "preprocessed width overflow".to_string())?;
    let final_h = scaled_h.checked_add(pad2).ok_or_else(|| "preprocessed height overflow".to_string())?;
    if final_w > max_dim || final_h > max_dim {
        return Err(format!("preprocessed OCR dimensions {final_w}x{final_h} (scale={}, padding_px={}) exceed max allowed dimension ({max_dim})", cfg.scale, cfg.padding_px));
    }
    let border_rgb = match cfg.border {
        OcrBorderMode::Corner => img.sample_corner_rgb(),
        OcrBorderMode::White => [255, 255, 255],
        OcrBorderMode::Black => [0, 0, 0],
    };
    let scaled = if scaled_w != pre_w || scaled_h != pre_h { img.resize_exact_simd(scaled_w, scaled_h, filter)? } else { img };
    let padded = if cfg.padding_px > 0 { scaled.pad_border_rgb(cfg.padding_px, border_rgb)? } else { scaled };
    let tf = OcrPreprocessTransform {
        pad_px: cfg.padding_px as f64,
        up_x: (scaled_w as f64) / (pre_w as f64),
        up_y: (scaled_h as f64) / (pre_h as f64),
        scaled_w: scaled_w as f64,
        scaled_h: scaled_h as f64,
    };
    Ok((padded, Some(tf)))
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct OcrLanguageInfo {
    pub language_tag: String,
    pub display_name: String,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq)]
pub struct RectF {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RawOcrWord {
    pub text: String,
    pub bounds_img: RectF,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RawOcrLine {
    pub text: String,
    pub words: Vec<RawOcrWord>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RawOcrResult {
    pub language_used: String,
    pub text_angle_deg: Option<f64>,
    pub lines: Vec<RawOcrLine>,
}

pub trait OcrBackend {
    fn engine_name(&self) -> &'static str;
    fn list_languages(&self) -> Result<(u32, Vec<OcrLanguageInfo>), String>;
    fn recognize_rgb(
        &self,
        img: &RawRgbImage,
        requested_language: Option<&str>,
        timeout_ms: u64,
    ) -> Result<RawOcrResult, String>;
}

/// Maps an OCR image-space bounding rectangle (`RectF`) into physical screen pixels,
/// accounting for target/crop origin (`origin_screen_px`) and downscale factors
/// (`scale_x = source_w / ocr_w`, `scale_y = source_h / ocr_h`).
/// Supports negative multi-monitor origins cleanly via `f64`/`i64` arithmetic.
pub(crate) fn map_ocr_rect_to_screen_px(
    rect: &RectF,
    origin_screen_px: (i32, i32),
    scale_x: f64,
    scale_y: f64,
) -> RectPx {
    let sx = if scale_x.is_finite() && scale_x > 0.0 {
        scale_x
    } else {
        1.0
    };
    let sy = if scale_y.is_finite() && scale_y > 0.0 {
        scale_y
    } else {
        1.0
    };
    let left = (origin_screen_px.0 as f64 + (rect.x.max(0.0) as f64) * sx).floor() as i64;
    let top = (origin_screen_px.1 as f64 + (rect.y.max(0.0) as f64) * sy).floor() as i64;
    let right =
        (origin_screen_px.0 as f64 + ((rect.x.max(0.0) + rect.width.max(0.0)) as f64) * sx).ceil()
            as i64;
    let bottom =
        (origin_screen_px.1 as f64 + ((rect.y.max(0.0) + rect.height.max(0.0)) as f64) * sy)
            .ceil() as i64;
    let width = (right - left).max(0).min(u32::MAX as i64) as u32;
    let height = (bottom - top).max(0).min(u32::MAX as i64) as u32;
    RectPx {
        x: left.clamp(i32::MIN as i64, i32::MAX as i64) as i32,
        y: top.clamp(i32::MIN as i64, i32::MAX as i64) as i32,
        width,
        height,
    }
}

fn union_rect_f(rects: &[RectF]) -> Option<RectF> {
    let first = rects.first()?;
    let mut min_x = first.x;
    let mut min_y = first.y;
    let mut max_x = first.x + first.width;
    let mut max_y = first.y + first.height;
    for r in &rects[1..] {
        min_x = min_x.min(r.x);
        min_y = min_y.min(r.y);
        max_x = max_x.max(r.x + r.width);
        max_y = max_y.max(r.y + r.height);
    }
    Some(RectF {
        x: min_x,
        y: min_y,
        width: (max_x - min_x).max(0.0),
        height: (max_y - min_y).max(0.0),
    })
}

fn valid_staged_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn decode_base64_bounded(input: &str, max_decoded_bytes: usize) -> Result<Vec<u8>, String> {
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if clean.is_empty() || !clean.len().is_multiple_of(4) {
        return Err("invalid base64 image payload length".into());
    }
    let est = (clean.len() / 4) * 3;
    if est > max_decoded_bytes + 3 {
        return Err(format!(
            "base64 image payload exceeds maximum allowed {max_decoded_bytes} bytes"
        ));
    }
    let val = |b: u8| -> Result<u8, String> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err("invalid base64 character in image payload".into()),
        }
    };
    let mut out = Vec::with_capacity(est);
    for chunk in clean.as_chunks::<4>().0 {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3])?;
                out.push((c << 6) | d);
            }
        } else if chunk[3] != b'=' {
            return Err("invalid base64 padding in image payload".into());
        }
        if out.len() > max_decoded_bytes {
            return Err(format!(
                "decoded image exceeds maximum allowed {max_decoded_bytes} bytes"
            ));
        }
    }
    Ok(out)
}

pub(crate) fn decode_png_bounded(bytes: &[u8]) -> Result<RawRgbImage, String> {
    if bytes.len() > HARD_OCR_ARTIFACT_BYTES {
        return Err(format!(
            "PNG artifact ({} bytes) exceeds maximum allowed {} bytes",
            bytes.len(),
            HARD_OCR_ARTIFACT_BYTES
        ));
    }
    if bytes.len() < 8 || &bytes[0..8] != b"\x89PNG\r\n\x1a\n" {
        return Err("artifact is not a valid PNG image".into());
    }
    let mut decoder = png::Decoder::new(Cursor::new(bytes));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder
        .read_info()
        .map_err(|e| format!("failed to parse PNG header: {e}"))?;
    let info = reader.info();
    let w = info.width;
    let h = info.height;
    validate_capture_bounds(&RectPx {
        x: 0,
        y: 0,
        width: w,
        height: h,
    })?;
    let buf_size = reader
        .output_buffer_size()
        .ok_or_else(|| "PNG output buffer size overflow".to_string())?;
    let mut buf = vec![0u8; buf_size];
    let frame_info = reader
        .next_frame(&mut buf)
        .map_err(|e| format!("failed to decode PNG frame: {e}"))?;
    let data = &buf[..frame_info.buffer_size()];
    let pixel_count = (w as usize) * (h as usize);
    let mut rgb = Vec::with_capacity(pixel_count * 3);
    match frame_info.color_type {
        png::ColorType::Rgb => {
            if data.len() < pixel_count * 3 {
                return Err("truncated RGB PNG frame".into());
            }
            rgb.extend_from_slice(&data[..pixel_count * 3]);
        }
        png::ColorType::Rgba => {
            if data.len() < pixel_count * 4 {
                return Err("truncated RGBA PNG frame".into());
            }
            for px in data[..pixel_count * 4].as_chunks::<4>().0 {
                rgb.push(px[0]);
                rgb.push(px[1]);
                rgb.push(px[2]);
            }
        }
        png::ColorType::Grayscale => {
            if data.len() < pixel_count {
                return Err("truncated Grayscale PNG frame".into());
            }
            for &g in &data[..pixel_count] {
                rgb.push(g);
                rgb.push(g);
                rgb.push(g);
            }
        }
        png::ColorType::GrayscaleAlpha => {
            if data.len() < pixel_count * 2 {
                return Err("truncated GrayscaleAlpha PNG frame".into());
            }
            for px in data[..pixel_count * 2].as_chunks::<2>().0 {
                rgb.push(px[0]);
                rgb.push(px[0]);
                rgb.push(px[0]);
            }
        }
        other => {
            return Err(format!("unsupported decoded PNG color type: {other:?}"));
        }
    }
    Ok(RawRgbImage {
        width: w,
        height: h,
        rgb,
    })
}
pub struct WinRtOcrBackend;

#[cfg(not(windows))]
impl OcrBackend for WinRtOcrBackend {
    fn engine_name(&self) -> &'static str {
        "windows_media_ocr"
    }
    fn list_languages(&self) -> Result<(u32, Vec<OcrLanguageInfo>), String> {
        Err("unsupported platform: Windows.Media.Ocr requires Windows 10/11".into())
    }
    fn recognize_rgb(
        &self,
        _img: &RawRgbImage,
        _requested_language: Option<&str>,
        _timeout_ms: u64,
    ) -> Result<RawOcrResult, String> {
        Err("unsupported platform: Windows.Media.Ocr requires Windows 10/11".into())
    }
}

#[cfg(windows)]
#[allow(clippy::upper_case_acronyms)]
mod winrt_ocr {
    use super::*;
    use std::ffi::c_void;
    use std::ptr;
    use std::thread;
    use std::time::Duration;

    type HRESULT = i32;
    type ULONG = u32;
    type HSTRING = *mut c_void;

    const RO_INIT_MULTITHREADED: i32 = 1;
    const RPC_E_CHANGED_MODE: HRESULT = -2147417850;
    const BITMAP_PIXEL_FORMAT_BGRA8: i32 = 87;
    const BITMAP_ALPHA_MODE_PREMULTIPLIED: i32 = 0;
    const BITMAP_BUFFER_ACCESS_WRITE: i32 = 2;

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
    struct BitmapPlaneDescription {
        start_index: i32,
        width: i32,
        height: i32,
        stride: i32,
    }

    // Verified against Windows SDK 10.0.26100.0 winrt headers:
    const IID_IOCR_ENGINE_STATICS: GUID = GUID {
        data1: 0x5bff_a85a,
        data2: 0x3384,
        data3: 0x3540,
        data4: [0x99, 0x40, 0x69, 0x91, 0x20, 0xd4, 0x28, 0xa8],
    };
    const IID_ILANGUAGE_FACTORY: GUID = GUID {
        data1: 0x9b02_52ac,
        data2: 0x0c27,
        data3: 0x44f8,
        data4: [0xb7, 0x92, 0x97, 0x93, 0xfb, 0x66, 0xc6, 0x3e],
    };
    const IID_ISOFTWARE_BITMAP_FACTORY: GUID = GUID {
        data1: 0xc99f_eb69,
        data2: 0x2d62,
        data3: 0x4d47,
        data4: [0xa6, 0xb3, 0x4f, 0xdb, 0x6a, 0x07, 0xfd, 0xf8],
    };
    const IID_IMEMORY_BUFFER: GUID = GUID {
        data1: 0xfbc4_dd2a,
        data2: 0x245b,
        data3: 0x11e4,
        data4: [0xaf, 0x98, 0x68, 0x94, 0x23, 0x26, 0x0c, 0xf8],
    };
    const IID_IMEMORY_BUFFER_BYTE_ACCESS: GUID = GUID {
        data1: 0x5b0d_3235,
        data2: 0x4dba,
        data3: 0x4d44,
        data4: [0x86, 0x5e, 0x8f, 0x1d, 0x0e, 0x4f, 0xd0, 0x4d],
    };
    const IID_ICLOSABLE: GUID = GUID {
        data1: 0x30d5_a829,
        data2: 0x7fa4,
        data3: 0x4026,
        data4: [0x83, 0xbb, 0xd7, 0x5b, 0xae, 0x4e, 0xa9, 0x9e],
    };
    const IID_IASYNC_INFO: GUID = GUID {
        data1: 0x0000_0036,
        data2: 0x0000,
        data3: 0x0000,
        data4: [0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    };

    #[link(name = "runtimeobject")]
    extern "system" {
        fn RoInitialize(init_type: i32) -> HRESULT;
        fn RoUninitialize();
        fn RoGetActivationFactory(
            activatable_class_id: HSTRING,
            iid: *const GUID,
            factory: *mut *mut c_void,
        ) -> HRESULT;
        fn WindowsCreateString(
            source_string: *const u16,
            length: u32,
            string: *mut HSTRING,
        ) -> HRESULT;
        fn WindowsDeleteString(string: HSTRING) -> HRESULT;
        fn WindowsGetStringRawBuffer(string: HSTRING, length: *mut u32) -> *const u16;
    }

    struct RoGuard(bool);
    impl RoGuard {
        fn init() -> Result<Self, String> {
            let hr = unsafe { RoInitialize(RO_INIT_MULTITHREADED) };
            if hr >= 0 {
                Ok(Self(true))
            } else if hr == RPC_E_CHANGED_MODE {
                Ok(Self(false))
            } else {
                Err(format!("RoInitialize failed (hr=0x{:08x})", hr as u32))
            }
        }
    }
    impl Drop for RoGuard {
        fn drop(&mut self) {
            if self.0 {
                unsafe { RoUninitialize() };
            }
        }
    }

    struct HStr(HSTRING);
    impl HStr {
        fn from_str(s: &str) -> Result<Self, String> {
            let wide: Vec<u16> = s.encode_utf16().collect();
            let mut h: HSTRING = ptr::null_mut();
            let hr = unsafe { WindowsCreateString(wide.as_ptr(), wide.len() as u32, &mut h) };
            if hr < 0 {
                return Err(format!("WindowsCreateString failed (hr=0x{:08x})", hr as u32));
            }
            Ok(Self(h))
        }
        fn take_to_string(h: HSTRING) -> String {
            if h.is_null() {
                return String::new();
            }
            let mut len: u32 = 0;
            let buf = unsafe { WindowsGetStringRawBuffer(h, &mut len) };
            let out = if buf.is_null() || len == 0 {
                String::new()
            } else {
                let slice = unsafe { std::slice::from_raw_parts(buf, len as usize) };
                String::from_utf16_lossy(slice)
            };
            unsafe {
                let _ = WindowsDeleteString(h);
            }
            out
        }
    }
    impl Drop for HStr {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = WindowsDeleteString(self.0);
                }
            }
        }
    }

    struct ComPtr(*mut c_void);
    impl ComPtr {
        fn new(p: *mut c_void) -> Option<Self> {
            if p.is_null() {
                None
            } else {
                Some(Self(p))
            }
        }
        fn as_ptr(&self) -> *mut c_void {
            self.0
        }
        unsafe fn vtbl(&self) -> *const *const c_void {
            *(self.0 as *const *const *const c_void)
        }
        fn query_interface(&self, iid: &GUID) -> Result<ComPtr, HRESULT> {
            let mut out: *mut c_void = ptr::null_mut();
            let hr = unsafe {
                let qi: extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT =
                    std::mem::transmute(*self.vtbl().add(0));
                qi(self.0, iid, &mut out)
            };
            if hr < 0 || out.is_null() {
                Err(hr)
            } else {
                Ok(ComPtr(out))
            }
        }
        fn close_if_closable(&self) {
            if let Ok(closable) = self.query_interface(&IID_ICLOSABLE) {
                unsafe {
                    let close_fn: extern "system" fn(*mut c_void) -> HRESULT =
                        std::mem::transmute(*closable.vtbl().add(6));
                    let _ = close_fn(closable.as_ptr());
                }
            }
        }
    }
    impl Drop for ComPtr {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let rel: extern "system" fn(*mut c_void) -> ULONG =
                        std::mem::transmute(*self.vtbl().add(2));
                    let _ = rel(self.0);
                }
            }
        }
    }

    fn get_factory(class_name: &str, iid: &GUID) -> Result<ComPtr, String> {
        let hclass = HStr::from_str(class_name)?;
        let mut raw: *mut c_void = ptr::null_mut();
        let hr = unsafe { RoGetActivationFactory(hclass.0, iid, &mut raw) };
        if hr < 0 {
            return Err(format!(
                "RoGetActivationFactory('{class_name}') failed (hr=0x{:08x})",
                hr as u32
            ));
        }
        ComPtr::new(raw)
            .ok_or_else(|| format!("RoGetActivationFactory('{class_name}') returned null"))
    }

    fn read_language_info(lang: &ComPtr) -> Result<OcrLanguageInfo, String> {
        let mut tag_h: HSTRING = ptr::null_mut();
        let mut disp_h: HSTRING = ptr::null_mut();
        unsafe {
            let get_tag: extern "system" fn(*mut c_void, *mut HSTRING) -> HRESULT =
                std::mem::transmute(*lang.vtbl().add(6));
            let hr = get_tag(lang.as_ptr(), &mut tag_h);
            if hr < 0 {
                return Err(format!("ILanguage::get_LanguageTag failed (hr=0x{:08x})", hr as u32));
            }
            let get_disp: extern "system" fn(*mut c_void, *mut HSTRING) -> HRESULT =
                std::mem::transmute(*lang.vtbl().add(7));
            let _ = get_disp(lang.as_ptr(), &mut disp_h);
        }
        Ok(OcrLanguageInfo {
            language_tag: HStr::take_to_string(tag_h),
            display_name: HStr::take_to_string(disp_h),
        })
    }

    fn list_languages_inner(
        statics: &ComPtr,
    ) -> Result<(u32, Vec<OcrLanguageInfo>), String> {
        let mut max_dim: u32 = 0;
        let mut vec_raw: *mut c_void = ptr::null_mut();
        unsafe {
            let get_max: extern "system" fn(*mut c_void, *mut u32) -> HRESULT =
                std::mem::transmute(*statics.vtbl().add(6));
            let hr = get_max(statics.as_ptr(), &mut max_dim);
            if hr < 0 {
                return Err(format!(
                    "IOcrEngineStatics::get_MaxImageDimension failed (hr=0x{:08x})",
                    hr as u32
                ));
            }
            let get_langs: extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT =
                std::mem::transmute(*statics.vtbl().add(7));
            let hr2 = get_langs(statics.as_ptr(), &mut vec_raw);
            if hr2 < 0 {
                return Err(format!(
                    "IOcrEngineStatics::get_AvailableRecognizerLanguages failed (hr=0x{:08x})",
                    hr2 as u32
                ));
            }
        }
        let Some(vec_view) = ComPtr::new(vec_raw) else {
            return Ok((max_dim, vec![]));
        };
        let mut size: u32 = 0;
        unsafe {
            let get_size: extern "system" fn(*mut c_void, *mut u32) -> HRESULT =
                std::mem::transmute(*vec_view.vtbl().add(7));
            let hr = get_size(vec_view.as_ptr(), &mut size);
            if hr < 0 {
                return Err(format!("IVectorView::get_Size failed (hr=0x{:08x})", hr as u32));
            }
        }
        let mut out = Vec::with_capacity(size.min(64) as usize);
        for i in 0..size {
            let mut lang_raw: *mut c_void = ptr::null_mut();
            let hr = unsafe {
                let get_at: extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> HRESULT =
                    std::mem::transmute(*vec_view.vtbl().add(6));
                get_at(vec_view.as_ptr(), i, &mut lang_raw)
            };
            if hr >= 0 {
                if let Some(lp) = ComPtr::new(lang_raw) {
                    if let Ok(info) = read_language_info(&lp) {
                        out.push(info);
                    }
                }
            }
        }
        Ok((max_dim, out))
    }

    pub(super) fn list_languages() -> Result<(u32, Vec<OcrLanguageInfo>), String> {
        let _ro = RoGuard::init()?;
        let statics = get_factory("Windows.Media.Ocr.OcrEngine", &IID_IOCR_ENGINE_STATICS)?;
        list_languages_inner(&statics)
    }
    fn build_software_bitmap(img: &RawRgbImage) -> Result<ComPtr, String> {
        let w = i32::try_from(img.width).map_err(|_| "image width exceeds i32")?;
        let h = i32::try_from(img.height).map_err(|_| "image height exceeds i32")?;
        if w <= 0 || h <= 0 {
            return Err("OCR image must have positive width and height".into());
        }
        let expected_rgb = (img.width as usize)
            .checked_mul(img.height as usize)
            .and_then(|p| p.checked_mul(3))
            .ok_or("OCR image size overflow")?;
        if img.rgb.len() < expected_rgb {
            return Err("OCR image RGB buffer is smaller than declared dimensions".into());
        }

        let factory = get_factory(
            "Windows.Graphics.Imaging.SoftwareBitmap",
            &IID_ISOFTWARE_BITMAP_FACTORY,
        )?;
        let mut bmp_raw: *mut c_void = ptr::null_mut();
        let hr = unsafe {
            let create_alpha: extern "system" fn(
                *mut c_void,
                i32,
                i32,
                i32,
                i32,
                *mut *mut c_void,
            ) -> HRESULT = std::mem::transmute(*factory.vtbl().add(7));
            create_alpha(
                factory.as_ptr(),
                BITMAP_PIXEL_FORMAT_BGRA8,
                w,
                h,
                BITMAP_ALPHA_MODE_PREMULTIPLIED,
                &mut bmp_raw,
            )
        };
        if hr < 0 {
            return Err(format!(
                "ISoftwareBitmapFactory::CreateWithAlpha failed (hr=0x{:08x})",
                hr as u32
            ));
        }
        let bmp = ComPtr::new(bmp_raw)
            .ok_or_else(|| "ISoftwareBitmapFactory::CreateWithAlpha returned null".to_string())?;

        let mut buf_raw: *mut c_void = ptr::null_mut();
        let hr_lock = unsafe {
            let lock_fn: extern "system" fn(*mut c_void, i32, *mut *mut c_void) -> HRESULT =
                std::mem::transmute(*bmp.vtbl().add(15));
            lock_fn(bmp.as_ptr(), BITMAP_BUFFER_ACCESS_WRITE, &mut buf_raw)
        };
        if hr_lock < 0 {
            bmp.close_if_closable();
            return Err(format!(
                "ISoftwareBitmap::LockBuffer failed (hr=0x{:08x})",
                hr_lock as u32
            ));
        }
        let bitmap_buf = ComPtr::new(buf_raw).ok_or_else(|| {
            bmp.close_if_closable();
            "ISoftwareBitmap::LockBuffer returned null".to_string()
        })?;

        let mut plane = BitmapPlaneDescription::default();
        let hr_plane = unsafe {
            let get_plane: extern "system" fn(
                *mut c_void,
                i32,
                *mut BitmapPlaneDescription,
            ) -> HRESULT = std::mem::transmute(*bitmap_buf.vtbl().add(7));
            get_plane(bitmap_buf.as_ptr(), 0, &mut plane)
        };
        if hr_plane < 0 || plane.stride < w * 4 || plane.start_index < 0 {
            bitmap_buf.close_if_closable();
            bmp.close_if_closable();
            return Err(format!(
                "IBitmapBuffer::GetPlaneDescription failed or invalid stride (hr=0x{:08x}, stride={})",
                hr_plane as u32, plane.stride
            ));
        }

        let mem_buf = bitmap_buf.query_interface(&IID_IMEMORY_BUFFER).map_err(|e| {
            bitmap_buf.close_if_closable();
            bmp.close_if_closable();
            format!("QI IMemoryBuffer failed (hr=0x{:08x})", e as u32)
        })?;
        let mut mem_ref_raw: *mut c_void = ptr::null_mut();
        let hr_ref = unsafe {
            let create_ref: extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT =
                std::mem::transmute(*mem_buf.vtbl().add(6));
            create_ref(mem_buf.as_ptr(), &mut mem_ref_raw)
        };
        if hr_ref < 0 {
            bitmap_buf.close_if_closable();
            bmp.close_if_closable();
            return Err(format!(
                "IMemoryBuffer::CreateReference failed (hr=0x{:08x})",
                hr_ref as u32
            ));
        }
        let mem_ref = ComPtr::new(mem_ref_raw).ok_or_else(|| {
            bitmap_buf.close_if_closable();
            bmp.close_if_closable();
            "IMemoryBuffer::CreateReference returned null".to_string()
        })?;

        let byte_access = mem_ref
            .query_interface(&IID_IMEMORY_BUFFER_BYTE_ACCESS)
            .map_err(|e| {
                mem_ref.close_if_closable();
                bitmap_buf.close_if_closable();
                bmp.close_if_closable();
                format!("QI IMemoryBufferByteAccess failed (hr=0x{:08x})", e as u32)
            })?;

        let mut dst_ptr: *mut u8 = ptr::null_mut();
        let mut dst_cap: u32 = 0;
        let hr_buf = unsafe {
            let get_buf: extern "system" fn(*mut c_void, *mut *mut u8, *mut u32) -> HRESULT =
                std::mem::transmute(*byte_access.vtbl().add(3));
            get_buf(byte_access.as_ptr(), &mut dst_ptr, &mut dst_cap)
        };
        let required_end = (plane.start_index as usize)
            .saturating_add((h as usize).saturating_mul(plane.stride as usize));
        if hr_buf < 0 || dst_ptr.is_null() || (dst_cap as usize) < required_end {
            mem_ref.close_if_closable();
            bitmap_buf.close_if_closable();
            bmp.close_if_closable();
            return Err(format!(
                "IMemoryBufferByteAccess::GetBuffer failed or capacity too small (hr=0x{:08x}, cap={dst_cap}, need={required_end})",
                hr_buf as u32
            ));
        }

        let dst_slice = unsafe { std::slice::from_raw_parts_mut(dst_ptr, dst_cap as usize) };
        let w_us = img.width as usize;
        let h_us = img.height as usize;
        let stride = plane.stride as usize;
        let base = plane.start_index as usize;
        for y in 0..h_us {
            let src_row = &img.rgb[y * w_us * 3..(y + 1) * w_us * 3];
            let dst_row = &mut dst_slice[base + y * stride..base + y * stride + w_us * 4];
            for x in 0..w_us {
                dst_row[x * 4] = src_row[x * 3 + 2];
                dst_row[x * 4 + 1] = src_row[x * 3 + 1];
                dst_row[x * 4 + 2] = src_row[x * 3];
                dst_row[x * 4 + 3] = 255;
            }
        }

        drop(byte_access);
        mem_ref.close_if_closable();
        drop(mem_ref);
        drop(mem_buf);
        bitmap_buf.close_if_closable();
        drop(bitmap_buf);

        Ok(bmp)
    }

    fn create_engine_for_tag(statics: &ComPtr, tag: &str) -> Result<ComPtr, String> {
        let lang_factory = get_factory("Windows.Globalization.Language", &IID_ILANGUAGE_FACTORY)?;
        let htag = HStr::from_str(tag)?;
        let mut lang_raw: *mut c_void = ptr::null_mut();
        let hr_l = unsafe {
            let create_l: extern "system" fn(*mut c_void, HSTRING, *mut *mut c_void) -> HRESULT =
                std::mem::transmute(*lang_factory.vtbl().add(6));
            create_l(lang_factory.as_ptr(), htag.0, &mut lang_raw)
        };
        if hr_l < 0 || lang_raw.is_null() {
            return Err(format!(
                "ILanguageFactory::CreateLanguage('{tag}') failed (hr=0x{:08x})",
                hr_l as u32
            ));
        }
        let lang_ptr = ComPtr(lang_raw);
        let mut eng_raw: *mut c_void = ptr::null_mut();
        let hr_e = unsafe {
            let try_create: extern "system" fn(
                *mut c_void,
                *mut c_void,
                *mut *mut c_void,
            ) -> HRESULT = std::mem::transmute(*statics.vtbl().add(9));
            try_create(statics.as_ptr(), lang_ptr.as_ptr(), &mut eng_raw)
        };
        if hr_e < 0 || eng_raw.is_null() {
            return Err(format!(
                "OcrEngine::TryCreateFromLanguage('{tag}') failed (hr=0x{:08x})",
                hr_e as u32
            ));
        }
        Ok(ComPtr(eng_raw))
    }
    pub(super) fn recognize_rgb(
        img: &RawRgbImage,
        requested_language: Option<&str>,
        timeout_ms: u64,
    ) -> Result<RawOcrResult, String> {
        let _ro = RoGuard::init()?;
        let statics = get_factory("Windows.Media.Ocr.OcrEngine", &IID_IOCR_ENGINE_STATICS)?;
        let (max_dim, available) = list_languages_inner(&statics)?;
        if available.is_empty() {
            return Err("no_ocr_languages_installed: Windows.Media.Ocr has no installed recognizer language packs".into());
        }
        if img.width > max_dim || img.height > max_dim {
            return Err(format!(
                "image dimensions {}x{} exceed Windows.Media.Ocr MaxImageDimension ({max_dim})",
                img.width, img.height
            ));
        }

        let engine: ComPtr = if let Some(req_tag) = requested_language {
            let req_trimmed = req_tag.trim();
            let Some(matched_lang) = available
                .iter()
                .find(|l| l.language_tag.eq_ignore_ascii_case(req_trimmed))
            else {
                let tags: Vec<&str> = available.iter().map(|l| l.language_tag.as_str()).collect();
                return Err(format!(
                    "unsupported_language: requested OCR language '{req_trimmed}' is not installed (available: [{}])",
                    tags.join(", ")
                ));
            };
            create_engine_for_tag(&statics, &matched_lang.language_tag)?
        } else {
            let mut eng_raw: *mut c_void = ptr::null_mut();
            let hr_u = unsafe {
                let try_user: extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT =
                    std::mem::transmute(*statics.vtbl().add(10));
                try_user(statics.as_ptr(), &mut eng_raw)
            };
            if hr_u >= 0 && !eng_raw.is_null() {
                ComPtr(eng_raw)
            } else {
                create_engine_for_tag(&statics, &available[0].language_tag)?
            }
        };

        let language_used = {
            let mut lraw: *mut c_void = ptr::null_mut();
            let hr = unsafe {
                let get_l: extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT =
                    std::mem::transmute(*engine.vtbl().add(7));
                get_l(engine.as_ptr(), &mut lraw)
            };
            if hr >= 0 {
                ComPtr::new(lraw)
                    .and_then(|lp| read_language_info(&lp).ok())
                    .map(|i| i.language_tag)
                    .unwrap_or_else(|| available[0].language_tag.clone())
            } else {
                available[0].language_tag.clone()
            }
        };

        let bmp = build_software_bitmap(img)?;
        let mut async_raw: *mut c_void = ptr::null_mut();
        let hr_rec = unsafe {
            let rec_fn: extern "system" fn(
                *mut c_void,
                *mut c_void,
                *mut *mut c_void,
            ) -> HRESULT = std::mem::transmute(*engine.vtbl().add(6));
            rec_fn(engine.as_ptr(), bmp.as_ptr(), &mut async_raw)
        };
        if hr_rec < 0 || async_raw.is_null() {
            bmp.close_if_closable();
            return Err(format!(
                "IOcrEngine::RecognizeAsync failed (hr=0x{:08x})",
                hr_rec as u32
            ));
        }
        let async_op = ComPtr(async_raw);
        let async_info = async_op.query_interface(&IID_IASYNC_INFO).map_err(|e| {
            bmp.close_if_closable();
            format!("QI IAsyncInfo failed (hr=0x{:08x})", e as u32)
        })?;

        let start = Instant::now();
        let timeout = Duration::from_millis(timeout_ms);
        loop {
            let mut status: i32 = 0;
            let hr_s = unsafe {
                let get_s: extern "system" fn(*mut c_void, *mut i32) -> HRESULT =
                    std::mem::transmute(*async_info.vtbl().add(7));
                get_s(async_info.as_ptr(), &mut status)
            };
            if hr_s < 0 {
                bmp.close_if_closable();
                return Err(format!(
                    "IAsyncInfo::get_Status failed (hr=0x{:08x})",
                    hr_s as u32
                ));
            }
            match status {
                1 => break,
                2 => {
                    bmp.close_if_closable();
                    return Err("OCR recognition was canceled".into());
                }
                3 => {
                    let mut err_hr: HRESULT = 0;
                    unsafe {
                        let get_err: extern "system" fn(*mut c_void, *mut HRESULT) -> HRESULT =
                            std::mem::transmute(*async_info.vtbl().add(8));
                        let _ = get_err(async_info.as_ptr(), &mut err_hr);
                    }
                    bmp.close_if_closable();
                    return Err(format!(
                        "OCR recognition failed with WinRT error (hr=0x{:08x})",
                        err_hr as u32
                    ));
                }
                _ => {
                    if start.elapsed() >= timeout {
                        unsafe {
                            let cancel_fn: extern "system" fn(*mut c_void) -> HRESULT =
                                std::mem::transmute(*async_info.vtbl().add(9));
                            let _ = cancel_fn(async_info.as_ptr());
                        }
                        bmp.close_if_closable();
                        return Err(format!("OCR recognition timed out after {timeout_ms} ms"));
                    }
                    thread::sleep(Duration::from_millis(2));
                }
            }
        }

        let mut res_raw: *mut c_void = ptr::null_mut();
        let hr_res = unsafe {
            let get_res: extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT =
                std::mem::transmute(*async_op.vtbl().add(8));
            get_res(async_op.as_ptr(), &mut res_raw)
        };
        bmp.close_if_closable();
        if hr_res < 0 || res_raw.is_null() {
            return Err(format!(
                "IAsyncOperation::GetResults failed (hr=0x{:08x})",
                hr_res as u32
            ));
        }
        let ocr_res = ComPtr(res_raw);

        let mut angle_raw: *mut c_void = ptr::null_mut();
        let text_angle_deg = unsafe {
            let get_ang: extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT =
                std::mem::transmute(*ocr_res.vtbl().add(7));
            if get_ang(ocr_res.as_ptr(), &mut angle_raw) >= 0 {
                ComPtr::new(angle_raw).and_then(|ap| {
                    let mut val: f64 = 0.0;
                    let get_v: extern "system" fn(*mut c_void, *mut f64) -> HRESULT =
                        std::mem::transmute(*ap.vtbl().add(6));
                    if get_v(ap.as_ptr(), &mut val) >= 0 && val.is_finite() {
                        Some(val)
                    } else {
                        None
                    }
                })
            } else {
                None
            }
        };

        let mut lines_raw: *mut c_void = ptr::null_mut();
        let hr_lines = unsafe {
            let get_lines: extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT =
                std::mem::transmute(*ocr_res.vtbl().add(6));
            get_lines(ocr_res.as_ptr(), &mut lines_raw)
        };
        if hr_lines < 0 {
            return Err(format!(
                "IOcrResult::get_Lines failed (hr=0x{:08x})",
                hr_lines as u32
            ));
        }
        let mut lines = Vec::new();
        if let Some(lines_vec) = ComPtr::new(lines_raw) {
            let mut line_count: u32 = 0;
            unsafe {
                let get_sz: extern "system" fn(*mut c_void, *mut u32) -> HRESULT =
                    std::mem::transmute(*lines_vec.vtbl().add(7));
                let _ = get_sz(lines_vec.as_ptr(), &mut line_count);
            }
            for li in 0..line_count {
                let mut lraw: *mut c_void = ptr::null_mut();
                let hr_li = unsafe {
                    let get_at: extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> HRESULT =
                        std::mem::transmute(*lines_vec.vtbl().add(6));
                    get_at(lines_vec.as_ptr(), li, &mut lraw)
                };
                if hr_li < 0 {
                    continue;
                }
                let Some(line_ptr) = ComPtr::new(lraw) else {
                    continue;
                };
                let mut line_text_h: HSTRING = ptr::null_mut();
                unsafe {
                    let get_t: extern "system" fn(*mut c_void, *mut HSTRING) -> HRESULT =
                        std::mem::transmute(*line_ptr.vtbl().add(7));
                    let _ = get_t(line_ptr.as_ptr(), &mut line_text_h);
                }
                let line_text = HStr::take_to_string(line_text_h);

                let mut words_raw: *mut c_void = ptr::null_mut();
                unsafe {
                    let get_w: extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT =
                        std::mem::transmute(*line_ptr.vtbl().add(6));
                    let _ = get_w(line_ptr.as_ptr(), &mut words_raw);
                }
                let mut words = Vec::new();
                if let Some(words_vec) = ComPtr::new(words_raw) {
                    let mut w_count: u32 = 0;
                    unsafe {
                        let get_sz: extern "system" fn(*mut c_void, *mut u32) -> HRESULT =
                            std::mem::transmute(*words_vec.vtbl().add(7));
                        let _ = get_sz(words_vec.as_ptr(), &mut w_count);
                    }
                    for wi in 0..w_count {
                        let mut wraw: *mut c_void = ptr::null_mut();
                        let hr_wi = unsafe {
                            let get_at: extern "system" fn(
                                *mut c_void,
                                u32,
                                *mut *mut c_void,
                            ) -> HRESULT = std::mem::transmute(*words_vec.vtbl().add(6));
                            get_at(words_vec.as_ptr(), wi, &mut wraw)
                        };
                        if hr_wi < 0 {
                            continue;
                        }
                        let Some(word_ptr) = ComPtr::new(wraw) else {
                            continue;
                        };
                        let mut rect = RectF {
                            x: 0.0,
                            y: 0.0,
                            width: 0.0,
                            height: 0.0,
                        };
                        let mut wtext_h: HSTRING = ptr::null_mut();
                        unsafe {
                            let get_r: extern "system" fn(*mut c_void, *mut RectF) -> HRESULT =
                                std::mem::transmute(*word_ptr.vtbl().add(6));
                            let _ = get_r(word_ptr.as_ptr(), &mut rect);
                            let get_t: extern "system" fn(*mut c_void, *mut HSTRING) -> HRESULT =
                                std::mem::transmute(*word_ptr.vtbl().add(7));
                            let _ = get_t(word_ptr.as_ptr(), &mut wtext_h);
                        }
                        words.push(RawOcrWord {
                            text: HStr::take_to_string(wtext_h),
                            bounds_img: rect,
                        });
                    }
                }
                lines.push(RawOcrLine {
                    text: line_text,
                    words,
                });
            }
        }

        Ok(RawOcrResult {
            language_used,
            text_angle_deg,
            lines,
        })
    }
}

#[cfg(windows)]
impl OcrBackend for WinRtOcrBackend {
    fn engine_name(&self) -> &'static str {
        "windows_media_ocr"
    }
    fn list_languages(&self) -> Result<(u32, Vec<OcrLanguageInfo>), String> {
        winrt_ocr::list_languages()
    }
    fn recognize_rgb(
        &self,
        img: &RawRgbImage,
        requested_language: Option<&str>,
        timeout_ms: u64,
    ) -> Result<RawOcrResult, String> {
        winrt_ocr::recognize_rgb(img, requested_language, timeout_ms)
    }
}
pub(crate) fn handle_list_ocr_languages() -> Result<Value, String> {
    handle_list_ocr_languages_with_backend(&WinRtOcrBackend)
}

pub(crate) fn handle_list_ocr_languages_with_backend(
    ocr: &dyn OcrBackend,
) -> Result<Value, String> {
    let (max_dim, languages) = ocr.list_languages()?;
    Ok(json!({
        "ocr_engine": ocr.engine_name(),
        "local_only": true,
        "confidence_supported": false,
        "max_image_dimension_px": max_dim,
        "available_languages": languages,
    }))
}

pub(crate) fn handle_ocr_read(
    backend: &dyn GuiBackend,
    args: &Value,
    staging_dir: Option<&Path>,
) -> Result<Value, String> {
    handle_ocr_read_with_backend(backend, &WinRtOcrBackend, args, staging_dir)
}

pub(crate) fn handle_ocr_read_with_backend(
    backend: &dyn GuiBackend,
    ocr: &dyn OcrBackend,
    args: &Value,
    staging_dir: Option<&Path>,
) -> Result<Value, String> {
    let t_total = Instant::now();
    let target_type = args
        .get("target_type")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "ocr_read requires explicit target_type ('window', 'element', or 'artifact'); desktop capture is not permitted"
                .to_string()
        })?
        .to_ascii_lowercase();

    let requested_language = match args.get("language") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let s = v
                .as_str()
                .ok_or("language must be a BCP-47 language tag string (e.g. 'en-US')")?
                .trim();
            if s.is_empty() {
                None
            } else {
                Some(s.to_string())
            }
        }
    };
    let timeout_ms = match args.get("timeout_ms") {
        None | Some(Value::Null) => DEFAULT_OCR_TIMEOUT_MS,
        Some(v) => {
            let ms = v.as_u64().ok_or("timeout_ms must be integer")?;
            if !(MIN_OCR_TIMEOUT_MS..=HARD_OCR_TIMEOUT_MS).contains(&ms) {
                return Err(format!(
                    "timeout_ms must be within {MIN_OCR_TIMEOUT_MS}..={HARD_OCR_TIMEOUT_MS}"
                ));
            }
            ms
        }
    };
    let max_chars = match args.get("max_chars") {
        None | Some(Value::Null) => DEFAULT_OCR_MAX_CHARS,
        Some(v) => {
            let n = v.as_u64().ok_or("max_chars must be integer")? as usize;
            if n == 0 || n > HARD_OCR_MAX_CHARS {
                return Err(format!("max_chars must be within 1..={HARD_OCR_MAX_CHARS}"));
            }
            n
        }
    };
    let max_lines = match args.get("max_lines") {
        None | Some(Value::Null) => DEFAULT_OCR_MAX_LINES,
        Some(v) => {
            let n = v.as_u64().ok_or("max_lines must be integer")? as usize;
            if n == 0 || n > HARD_OCR_MAX_LINES {
                return Err(format!("max_lines must be within 1..={HARD_OCR_MAX_LINES}"));
            }
            n
        }
    };
    let max_words = match args.get("max_words") {
        None | Some(Value::Null) => DEFAULT_OCR_MAX_WORDS,
        Some(v) => {
            let n = v.as_u64().ok_or("max_words must be integer")? as usize;
            if n == 0 || n > HARD_OCR_MAX_WORDS {
                return Err(format!("max_words must be within 1..={HARD_OCR_MAX_WORDS}"));
            }
            n
        }
    };
    let include_words = match args.get("include_words") {
        None | Some(Value::Null) => true,
        Some(v) => v.as_bool().ok_or("include_words must be boolean")?,
    };
    let caller_max_dim = match args.get("max_dimension_px") {
        None | Some(Value::Null) => HARD_OCR_DIMENSION_PX,
        Some(v) => {
            let d = v.as_u64().ok_or("max_dimension_px must be integer")?;
            if !(64..=HARD_OCR_DIMENSION_PX as u64).contains(&d) {
                return Err(format!(
                    "max_dimension_px must be within 64..={HARD_OCR_DIMENSION_PX}"
                ));
            }
            d as u32
        }
    };

    let (engine_max_dim, available_languages) = ocr.list_languages()?;
    if available_languages.is_empty() {
        return Err("no_ocr_languages_installed: no local OCR language packs available".into());
    }
    if let Some(ref req_lang) = requested_language {
        if !available_languages
            .iter()
            .any(|l| l.language_tag.eq_ignore_ascii_case(req_lang))
        {
            let tags: Vec<&str> = available_languages
                .iter()
                .map(|l| l.language_tag.as_str())
                .collect();
            return Err(format!(
                "unsupported_language: requested OCR language '{req_lang}' is not installed (available: [{}])",
                tags.join(", ")
            ));
        }
    }

    let t_acquire = Instant::now();
    let (
        mut img,
        origin_x,
        origin_y,
        mut base_scale_x,
        mut base_scale_y,
        dpi_x,
        dpi_y,
        scale_factor,
        extra_meta,
    ) = match target_type.as_str() {
        "window" => {
            let (hwnd, expected_pid) = parse_target_hwnd_pid(args, "ocr_read")?;
            let crop_rect = parse_optional_crop_rect(args)?;
            let pre_proc_creation = if backend.backend_kind() == "mock_synthetic" {
                None
            } else {
                query_process_creation_time_100ns(expected_pid)
            };
            let windows = backend.list_windows()?;
            let win = windows
                .into_iter()
                .find(|w| w.hwnd == hwnd)
                .ok_or_else(|| format!("target window hwnd {hwnd} not found"))?;
            if win.pid != expected_pid {
                return Err(format!(
                    "target window hwnd {hwnd} pid mismatch: expected {expected_pid}, actual {}",
                    win.pid
                ));
            }
            verify_capture_target_identity_and_geometry(
                backend,
                hwnd,
                expected_pid,
                pre_proc_creation,
                &win,
            )?;
            let backend_req = crate::gpu_capture::parse_capture_backend_request(args)?;
            let (frame, _backend_meta) = crate::gpu_capture::capture_window_with_backend(backend, hwnd, backend_req)?;
            crate::win32::ensure_verified_physical_mapping(&frame, "ocr_read window")?;
            let window_geometry = frame.window_geometry.clone();
            let mut image = frame.image;
            let mut ox = frame.target_bounds_px.x;
            let mut oy = frame.target_bounds_px.y;
            let mut applied_crop = Value::Null;
            if let Some(crop) = crop_rect {
                let (rx, ry, rw, rh) = translate_crop_rect_to_target(
                    &crop,
                    &frame.target_bounds_px,
                    image.width,
                    image.height,
                )?;
                image = image.crop(rx, ry, rw, rh)?;
                ox = crop.x;
                oy = crop.y;
                applied_crop = json!(crop);
            }
            (
                image,
                ox,
                oy,
                1.0_f64,
                1.0_f64,
                Some(frame.dpi_x),
                Some(frame.dpi_y),
                Some(frame.scale_factor),
                {
                    let mut m = json!({
                        "window": win,
                        "crop_rect_px": applied_crop,
                        "capture_mode": "window_only",
                    });
                    if let (Some(geom), Some(obj)) = (window_geometry, m.as_object_mut()) {
                        obj.insert("window_geometry".into(), json!(geom));
                    }
                    m
                },
            )
        }
        "element" => {
            let backend_req = crate::gpu_capture::parse_capture_backend_request(args)?;
            let (hwnd, expected_pid) = parse_target_hwnd_pid(args, "ocr_read")?;
            let (selector, resolved_ref) =
                parse_selector_or_element_ref(backend, args, hwnd, expected_pid, "ocr_read")?;
            let padding_px = match args.get("padding_px") {
                None | Some(Value::Null) => 0u32,
                Some(v) => {
                    let p = v.as_u64().ok_or("padding_px must be integer")?;
                    if p > HARD_CAPTURE_PADDING_PX as u64 {
                        return Err(format!(
                            "padding_px must be within 0..={HARD_CAPTURE_PADDING_PX}"
                        ));
                    }
                    p as u32
                }
            };
            let pre_proc_creation = if backend.backend_kind() == "mock_synthetic" {
                None
            } else {
                query_process_creation_time_100ns(expected_pid)
            };
            let state_req = InspectControlStateRequest {
                expected_pid,
                selector,
                timeout_ms: timeout_ms.min(uia::HARD_TIMEOUT_MS),
            };
            let state_res = backend.inspect_control_state(hwnd, &state_req)?;
            verify_capture_target_identity_and_geometry(
                backend,
                hwnd,
                expected_pid,
                pre_proc_creation,
                &state_res.window,
            )?;
            let (frame, _backend_meta) = crate::gpu_capture::capture_window_with_backend(backend, hwnd, backend_req)?;
            crate::win32::ensure_verified_physical_mapping(&frame, "ocr_read element")?;
            let crop_rect = clamp_padded_element_crop(
                &frame.target_bounds_px,
                &state_res.element.bounds_px,
                padding_px,
            )?;
            let (rx, ry, rw, rh) = translate_crop_rect_to_target(
                &crop_rect,
                &frame.target_bounds_px,
                frame.image.width,
                frame.image.height,
            )?;
            let cropped = frame.image.crop(rx, ry, rw, rh)?;
            let mut meta = json!({
                "window": state_res.window,
                "element": state_res.element,
                "crop_rect_px": crop_rect,
                "padding_px": padding_px,
                "capture_mode": "window_only_element_crop",
                "pre_capture_identity_verified": true,
            });
            if let (Some(geom), Some(obj)) = (frame.window_geometry, meta.as_object_mut()) {
                obj.insert("window_geometry".into(), json!(geom));
            }
            if let (Some(rr), Some(obj)) = (resolved_ref, meta.as_object_mut()) {
                obj.insert("resolved_ref".into(), rr);
            }
            (
                cropped,
                crop_rect.x,
                crop_rect.y,
                1.0_f64,
                1.0_f64,
                Some(frame.dpi_x),
                Some(frame.dpi_y),
                Some(frame.scale_factor),
                meta,
            )
        }
        "artifact" => {
            let staged_file = args
                .get("staged_file")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let b64 = args
                .get("image_png_base64")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if staged_file.is_some() && b64.is_some() {
                return Err(
                    "ocr_read artifact accepts either 'staged_file' or 'image_png_base64', not both"
                        .into(),
                );
            }
            let png_bytes = if let Some(fname) = staged_file {
                if !valid_staged_filename(fname) {
                    return Err(
                        "invalid staged_file name (path traversal or unsupported chars)".into(),
                    );
                }
                let dir = staging_dir.ok_or_else(|| {
                    "staged_file requires SMH_ARTIFACT_STAGING_DIR to be configured".to_string()
                })?;
                let path = dir.join(fname);
                let meta = fs::symlink_metadata(&path)
                    .map_err(|e| format!("staged_file '{fname}' not accessible: {e}"))?;
                if !meta.file_type().is_file() {
                    return Err(format!("staged_file '{fname}' is not a regular file"));
                }
                if meta.len() as usize > HARD_OCR_ARTIFACT_BYTES {
                    return Err(format!(
                        "staged_file '{fname}' exceeds maximum allowed {HARD_OCR_ARTIFACT_BYTES} bytes"
                    ));
                }
                fs::read(&path).map_err(|e| format!("failed to read staged_file '{fname}': {e}"))?
            } else if let Some(b64_str) = b64 {
                decode_base64_bounded(b64_str, HARD_OCR_ARTIFACT_BYTES)?
            } else {
                return Err(
                    "ocr_read target_type='artifact' requires 'staged_file' or 'image_png_base64'"
                        .into(),
                );
            };
            let mut image = decode_png_bounded(&png_bytes)?;
            let mut ox = 0i32;
            let mut oy = 0i32;
            let mut sx = 1.0_f64;
            let mut sy = 1.0_f64;
            let mut dx = None;
            let mut dy = None;
            let mut sf = None;
            if let Some(cm) = args.get("coordinate_mapping").and_then(Value::as_object) {
                if let Some(orig) = cm.get("origin_screen_px").and_then(Value::as_object) {
                    ox = orig.get("x").and_then(Value::as_i64).unwrap_or(0) as i32;
                    oy = orig.get("y").and_then(Value::as_i64).unwrap_or(0) as i32;
                }
                if let Some(v) = cm
                    .get("scale_x")
                    .and_then(Value::as_f64)
                    .filter(|v| v.is_finite() && *v > 0.0)
                {
                    sx = v;
                }
                if let Some(v) = cm
                    .get("scale_y")
                    .and_then(Value::as_f64)
                    .filter(|v| v.is_finite() && *v > 0.0)
                {
                    sy = v;
                }
                dx = cm.get("dpi_x").and_then(Value::as_u64).map(|v| v as u32);
                dy = cm.get("dpi_y").and_then(Value::as_u64).map(|v| v as u32);
                sf = cm.get("scale_factor").and_then(Value::as_f64);
            }
            if let Some(crop) = parse_optional_crop_rect(args)? {
                let rx = u32::try_from(crop.x)
                    .map_err(|_| "artifact crop_rect_px.x must be non-negative image offset")?;
                let ry = u32::try_from(crop.y)
                    .map_err(|_| "artifact crop_rect_px.y must be non-negative image offset")?;
                image = image.crop(rx, ry, crop.width, crop.height)?;
                ox = ox.saturating_add(((rx as f64) * sx).round() as i32);
                oy = oy.saturating_add(((ry as f64) * sy).round() as i32);
            }
            (
                image,
                ox,
                oy,
                sx,
                sy,
                dx,
                dy,
                sf,
                json!({
                    "capture_mode": "authorized_artifact",
                    "artifact_bytes": png_bytes.len(),
                }),
            )
        }
        other => {
            return Err(format!(
                "ocr_read unsupported target_type '{other}' (expected 'window', 'element', or 'artifact'; desktop fallback is prohibited)"
            ));
        }
    };
    let capture_or_decode_ms = t_acquire.elapsed().as_millis() as u64;

    let source_w = img.width;
    let source_h = img.height;
    let effective_max_dim = caller_max_dim
        .min(engine_max_dim.max(64))
        .min(HARD_OCR_DIMENSION_PX);
    let resize_filter = match args.get("resize_filter") {
        None | Some(Value::Null) => crate::codec::ResizeFilter::Bilinear,
        Some(Value::String(s)) => crate::codec::ResizeFilter::parse(s)?,
        _ => return Err("resize_filter must be a string ('nearest', 'box', 'bilinear', 'catmull_rom', or 'lanczos3')".into()),
    };
    let t_downscale = Instant::now();
    if img.width > effective_max_dim || img.height > effective_max_dim {
        img = img.downscale_if_needed_with_filter(Some(effective_max_dim), Some(effective_max_dim), resize_filter)?;
        base_scale_x *= source_w as f64 / img.width as f64;
        base_scale_y *= source_h as f64 / img.height as f64;
    }
    let downscale_ms = t_downscale.elapsed().as_millis() as u64;

    let preprocess_cfg = parse_ocr_preprocess_config(args)?;
    let (pre_preprocess_w, pre_preprocess_h) = (img.width, img.height);
    let t_preprocess = Instant::now();
    let (img, preprocess_tf) = apply_ocr_preprocess(img, preprocess_cfg, resize_filter, effective_max_dim)?;
    let preprocess_ms = t_preprocess.elapsed().as_millis() as u64;

    let t_ocr = Instant::now();
    let raw = ocr.recognize_rgb(&img, requested_language.as_deref(), timeout_ms)?;
    let ocr_ms = t_ocr.elapsed().as_millis() as u64;

    let mut out_lines = Vec::new();
    let mut full_text = String::new();
    let mut total_chars = 0usize;
    let mut total_words = 0usize;
    let mut truncated = false;

    for raw_line in &raw.lines {
        if out_lines.len() >= max_lines {
            truncated = true;
            break;
        }
        let remaining_chars = max_chars.saturating_sub(total_chars);
        if remaining_chars == 0 {
            truncated = true;
            break;
        }
        let (line_text, line_cut) = uia::truncate_chars(&raw_line.text, remaining_chars);
        if line_cut {
            truncated = true;
        }
        total_chars += line_text.chars().count();
        if !full_text.is_empty() {
            full_text.push('\n');
        }
        full_text.push_str(&line_text);

        let word_rects: Vec<RectF> = raw_line.words.iter().map(|w| match preprocess_tf {
            Some(ref tf) => unmap_preprocessed_rect(&w.bounds_img, tf),
            None => w.bounds_img,
        }).collect();
        let line_bounds_img = union_rect_f(&word_rects);
        let line_bounds_screen = line_bounds_img.as_ref().map(|r| {
            map_ocr_rect_to_screen_px(r, (origin_x, origin_y), base_scale_x, base_scale_y)
        });

        let mut words_json = Vec::new();
        for (idx, w) in raw_line.words.iter().enumerate() {
            if total_words >= max_words {
                truncated = true;
                break;
            }
            total_words += 1;
            if include_words {
                let unmapped_bounds = word_rects[idx];
                let wb_screen = map_ocr_rect_to_screen_px(
                    &unmapped_bounds,
                    (origin_x, origin_y),
                    base_scale_x,
                    base_scale_y,
                );
                words_json.push(json!({
                    "text": w.text,
                    "bounds_image_px": unmapped_bounds,
                    "bounds_screen_px": wb_screen,
                }));
            }
        }

        let mut lobj = json!({
            "text": line_text,
            "bounds_image_px": line_bounds_img,
            "bounds_screen_px": line_bounds_screen,
            "word_count": raw_line.words.len(),
        });
        if include_words {
            if let Some(m) = lobj.as_object_mut() {
                m.insert("words".into(), json!(words_json));
            }
        }
        out_lines.push(lobj);
    }

    let mut out = json!({
        "backend": backend.backend_kind(),
        "ocr_engine": ocr.engine_name(),
        "local_only": true,
        "uia_first_policy": "UIA is primary; local OCR is caller-requested fallback for inaccessible/painted text",
        "confidence_supported": false,
        "not_for_exact_draft_verification": true,
        "coordinate_space": "physical_pixels",
        "target_type": target_type,
        "language_used": raw.language_used,
        "available_languages": available_languages,
        "text_angle_deg": raw.text_angle_deg,
        "source_width_px": source_w,
        "source_height_px": source_h,
        "ocr_width_px": img.width,
        "ocr_height_px": img.height,
        "coordinate_mapping": {
            "origin_screen_px": { "x": origin_x, "y": origin_y },
            "scale_x": base_scale_x,
            "scale_y": base_scale_y,
            "dpi_x": dpi_x,
            "dpi_y": dpi_y,
            "scale_factor": scale_factor,
        },
        "text": full_text,
        "lines": out_lines,
        "lines_count": out_lines.len(),
        "words_count": total_words,
        "total_chars": total_chars,
        "complete": !truncated,
        "truncated": truncated,
        "resize_filter": resize_filter.as_str(),
        "preprocessing": {
            "applied": preprocess_tf.is_some(),
            "scale": preprocess_cfg.scale,
            "padding_px": preprocess_cfg.padding_px,
            "border": preprocess_cfg.border.as_str(),
            "pre_width_px": pre_preprocess_w,
            "pre_height_px": pre_preprocess_h,
            "ocr_width_px": img.width,
            "ocr_height_px": img.height,
        },
        "timings_ms": {
            "capture_or_decode_ms": capture_or_decode_ms,
            "downscale_ms": downscale_ms,
            "preprocess_ms": preprocess_ms,
            "ocr_ms": ocr_ms,
            "total_ms": t_total.elapsed().as_millis() as u64,
        },
    });
    if let (Some(out_obj), Some(extra_obj)) = (out.as_object_mut(), extra_meta.as_object()) {
        for (k, v) in extra_obj {
            out_obj.insert(k.clone(), v.clone());
        }
    }
    Ok(out)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::encode_png;
    use crate::mock::MockGuiBackend;

    struct MockOcrBackend {
        langs: Vec<OcrLanguageInfo>,
        max_dim: u32,
        lines: Vec<RawOcrLine>,
    }

    impl MockOcrBackend {
        fn sample() -> Self {
            Self {
                langs: vec![
                    OcrLanguageInfo {
                        language_tag: "en-US".into(),
                        display_name: "English (United States)".into(),
                    },
                    OcrLanguageInfo {
                        language_tag: "ja".into(),
                        display_name: "Japanese".into(),
                    },
                ],
                max_dim: 4096,
                lines: vec![
                    RawOcrLine {
                        text: "Hello World".into(),
                        words: vec![
                            RawOcrWord {
                                text: "Hello".into(),
                                bounds_img: RectF {
                                    x: 10.0,
                                    y: 20.0,
                                    width: 50.0,
                                    height: 16.0,
                                },
                            },
                            RawOcrWord {
                                text: "World".into(),
                                bounds_img: RectF {
                                    x: 68.0,
                                    y: 20.0,
                                    width: 52.0,
                                    height: 16.0,
                                },
                            },
                        ],
                    },
                    RawOcrLine {
                        text: "æ—¥æœ¬èªžãƒ†ã‚¹ãƒˆ".into(),
                        words: vec![RawOcrWord {
                            text: "æ—¥æœ¬èªžãƒ†ã‚¹ãƒˆ".into(),
                            bounds_img: RectF {
                                x: 10.0,
                                y: 48.0,
                                width: 90.0,
                                height: 18.0,
                            },
                        }],
                    },
                ],
            }
        }
    }

    impl OcrBackend for MockOcrBackend {
        fn engine_name(&self) -> &'static str {
            "mock_ocr"
        }
        fn list_languages(&self) -> Result<(u32, Vec<OcrLanguageInfo>), String> {
            Ok((self.max_dim, self.langs.clone()))
        }
        fn recognize_rgb(
            &self,
            _img: &RawRgbImage,
            requested_language: Option<&str>,
            _timeout_ms: u64,
        ) -> Result<RawOcrResult, String> {
            Ok(RawOcrResult {
                language_used: requested_language.unwrap_or("en-US").to_string(),
                text_angle_deg: Some(0.0),
                lines: self.lines.clone(),
            })
        }
    }

    #[test]
    fn map_ocr_rect_handles_negative_origin_and_downscale() {
        let r = RectF {
            x: 10.0,
            y: 20.0,
            width: 50.0,
            height: 15.0,
        };
        let mapped = map_ocr_rect_to_screen_px(&r, (-1920, -200), 2.0, 2.0);
        assert_eq!(
            mapped,
            RectPx {
                x: -1900,
                y: -160,
                width: 100,
                height: 30,
            }
        );
    }

    #[test]
    fn ocr_read_enforces_no_desktop_fallback_language_caps_and_artifact_mapping() {
        let gui = MockGuiBackend;
        let ocr = MockOcrBackend::sample();

        // 1. Desktop/display target_type rejected (no implicit desktop fallback)
        assert!(handle_ocr_read_with_backend(
            &gui,
            &ocr,
            &json!({ "target_type": "desktop" }),
            None
        )
        .is_err());
        assert!(handle_ocr_read_with_backend(
            &gui,
            &ocr,
            &json!({ "target_type": "display", "display_id": "DISPLAY1" }),
            None
        )
        .is_err());

        // 2. Unsupported requested language fails explicitly with available list
        let lang_err = handle_ocr_read_with_backend(
            &gui,
            &ocr,
            &json!({
                "target_type": "artifact",
                "image_png_base64": "AAAA",
                "language": "de-DE"
            }),
            None,
        )
        .unwrap_err();
        assert!(lang_err.contains("unsupported_language"));
        assert!(lang_err.contains("en-US"));

        // 3. Staged artifact path traversal rejected
        let tmp_dir = std::env::temp_dir().join(format!("smh-ocr-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp_dir);
        assert!(handle_ocr_read_with_backend(
            &gui,
            &ocr,
            &json!({ "target_type": "artifact", "staged_file": "../escape.png" }),
            Some(&tmp_dir)
        )
        .is_err());

        // 4. Valid staged PNG artifact + downscale + negative origin coordinate mapping
        let img = RawRgbImage {
            width: 200,
            height: 100,
            rgb: vec![0xFF; 200 * 100 * 3],
        };
        let png_bytes = encode_png(&img).unwrap();
        fs::write(tmp_dir.join("fixture.png"), &png_bytes).unwrap();
        let res = handle_ocr_read_with_backend(
            &gui,
            &ocr,
            &json!({
                "target_type": "artifact",
                "staged_file": "fixture.png",
                "language": "ja",
                "max_dimension_px": 100,
                "coordinate_mapping": {
                    "origin_screen_px": { "x": -1000, "y": -500 },
                    "scale_x": 1.0,
                    "scale_y": 1.0,
                    "dpi_x": 144,
                    "dpi_y": 144,
                    "scale_factor": 1.5
                }
            }),
            Some(&tmp_dir),
        )
        .expect("valid artifact OCR should succeed");
        assert_eq!(res["ocr_engine"], "mock_ocr");
        assert_eq!(res["language_used"], "ja");
        assert_eq!(res["confidence_supported"], false);
        assert_eq!(res["not_for_exact_draft_verification"], true);
        assert_eq!(res["source_width_px"], 200);
        assert_eq!(res["ocr_width_px"], 100);
        assert_eq!(res["complete"], true);
        assert_eq!(res["truncated"], false);
        // Word 0 img rect (10,20,50,16) scaled 2x -> (20,40,100,32) + origin (-1000,-500) = (-980,-460,100,32)
        let w0 = &res["lines"][0]["words"][0]["bounds_screen_px"];
        assert_eq!(w0["x"], -980);
        assert_eq!(w0["y"], -460);
        assert_eq!(w0["width"], 100);
        assert_eq!(w0["height"], 32);

        // 5. Bounded truncation (`max_lines: 1`) reports truncated=true, complete=false
        let trunc = handle_ocr_read_with_backend(
            &gui,
            &ocr,
            &json!({
                "target_type": "artifact",
                "staged_file": "fixture.png",
                "max_lines": 1
            }),
            Some(&tmp_dir),
        )
        .unwrap();
        assert_eq!(trunc["lines_count"], 1);
        assert_eq!(trunc["truncated"], true);
        assert_eq!(trunc["complete"], false);

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[cfg(windows)]
    #[test]
    fn winrt_ocr_lists_languages_and_max_dimension_natively() {
        let res = handle_list_ocr_languages().expect("WinRT list_ocr_languages should succeed");
        assert_eq!(res["ocr_engine"], "windows_media_ocr");
        assert_eq!(res["local_only"], true);
        assert_eq!(res["confidence_supported"], false);
        assert!(res["max_image_dimension_px"].as_u64().unwrap() >= 1000);
    }

    #[test]
    fn step53a_preprocess_coordinate_unmapping_and_bounds_fail_closed() {
        let tf = OcrPreprocessTransform {
            pad_px: 16.0,
            up_x: 2.0,
            up_y: 2.0,
            scaled_w: 200.0,
            scaled_h: 80.0,
        };
        let pre_rect = RectF { x: 36.0, y: 26.0, width: 60.0, height: 24.0 };
        let unmapped = unmap_preprocessed_rect(&pre_rect, &tf);
        assert!((unmapped.x - 10.0).abs() < 1e-4);
        assert!((unmapped.y - 5.0).abs() < 1e-4);
        assert!((unmapped.width - 30.0).abs() < 1e-4);
        assert!((unmapped.height - 12.0).abs() < 1e-4);

        let screen = map_ocr_rect_to_screen_px(&unmapped, (-1920, -100), 1.0, 1.0);
        assert_eq!(screen.x, -1910);
        assert_eq!(screen.y, -95);
        assert_eq!(screen.width, 30);
        assert_eq!(screen.height, 12);

        let bleed = RectF { x: 4.0, y: 4.0, width: 240.0, height: 120.0 };
        let clamped = unmap_preprocessed_rect(&bleed, &tf);
        assert_eq!(clamped.x, 0.0);
        assert_eq!(clamped.y, 0.0);
        assert!((clamped.width - 100.0).abs() < 1e-4);
        assert!((clamped.height - 40.0).abs() < 1e-4);

        assert!(parse_ocr_preprocess_config(&json!({ "preprocess_scale": 0.5 })).is_err());
        assert!(parse_ocr_preprocess_config(&json!({ "preprocess_scale": 3.5 })).is_err());
        assert!(parse_ocr_preprocess_config(&json!({ "preprocess_padding_px": 65 })).is_err());
        assert!(parse_ocr_preprocess_config(&json!({ "preprocess_border": "red" })).is_err());

        let img = RawRgbImage { width: 2000, height: 2000, rgb: vec![255u8; 2000 * 2000 * 3] };
        let cfg = OcrPreprocessConfig { scale: 2.5, padding_px: 16, border: OcrBorderMode::Corner };
        assert!(apply_ocr_preprocess(img, cfg, crate::codec::ResizeFilter::Bilinear, 4096).is_err());
    }

    #[test]
    fn step53a_ocr_read_opt_in_preprocessing_preserves_default_and_maps_coords() {
        let gui = MockGuiBackend;
        let ocr = MockOcrBackend {
            langs: vec![OcrLanguageInfo {
                language_tag: "en-US".into(),
                display_name: "English (United States)".into(),
            }],
            max_dim: 4096,
            lines: vec![RawOcrLine {
                text: "Save".into(),
                words: vec![RawOcrWord {
                    text: "Save".into(),
                    bounds_img: RectF { x: 26.0, y: 24.0, width: 40.0, height: 20.0 },
                }],
            }],
        };

        let sample_img = RawRgbImage { width: 60, height: 20, rgb: vec![240u8; 60 * 20 * 3] };
        let png_bytes = encode_png(&sample_img).unwrap();
        let b64 = {
            const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut out = String::new();
            for chunk in png_bytes.chunks(3) {
                let b0 = chunk[0] as u32;
                let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
                let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
                let n = (b0 << 16) | (b1 << 8) | b2;
                out.push(TBL[((n >> 18) & 63) as usize] as char);
                out.push(TBL[((n >> 12) & 63) as usize] as char);
                out.push(if chunk.len() > 1 { TBL[((n >> 6) & 63) as usize] as char } else { '=' });
                out.push(if chunk.len() > 2 { TBL[(n & 63) as usize] as char } else { '=' });
            }
            out
        };

        let res_def = handle_ocr_read_with_backend(
            &gui, &ocr,
            &json!({ "target_type": "artifact", "image_png_base64": b64, "language": "en-US" }),
            None,
        ).unwrap();
        assert_eq!(res_def["preprocessing"]["applied"], false);
        assert_eq!(res_def["ocr_width_px"], 60);
        assert_eq!(res_def["ocr_height_px"], 20);

        let res_pre = handle_ocr_read_with_backend(
            &gui, &ocr,
            &json!({
                "target_type": "artifact",
                "image_png_base64": b64,
                "language": "en-US",
                "resize_filter": "catmull_rom",
                "preprocess_scale": 2.0,
                "preprocess_padding_px": 16,
                "preprocess_border": "corner",
                "coordinate_mapping": { "origin_screen_px": { "x": -100, "y": 50 }, "scale_x": 1.0, "scale_y": 1.0 }
            }),
            None,
        ).unwrap();
        assert_eq!(res_pre["preprocessing"]["applied"], true);
        assert_eq!(res_pre["preprocessing"]["scale"], 2.0);
        assert_eq!(res_pre["preprocessing"]["padding_px"], 16);
        assert_eq!(res_pre["ocr_width_px"], 152);
        assert_eq!(res_pre["ocr_height_px"], 72);
        let wb = &res_pre["lines"][0]["words"][0]["bounds_screen_px"];
        assert_eq!(wb["x"], -95);
        assert_eq!(wb["y"], 54);
        assert_eq!(wb["width"], 20);
        assert_eq!(wb["height"], 10);
    }

    /// Manual STEP-53A/54A native Rust `fast_image_resize` + `WinRtOcrBackend` corpus benchmark.
    ///
    /// Usage (PowerShell):
    /// ```powershell
    /// $env:SMH_OCR_BENCH_CORPUS_DIR = "<path-to-synthetic-ocr-corpus>"
    /// cargo test -p smh-plugin-windows-gui-read --profile staging-opt --locked --offline bench_step53a_ocr_preprocessing_corpus -- --ignored --nocapture
    /// ```
    #[test]
    #[ignore = "Manual OCR preprocessing benchmark; requires SMH_OCR_BENCH_CORPUS_DIR=<corpus_dir> containing manifest.json"]
    fn bench_step53a_ocr_preprocessing_corpus() {
        let corpus_dir_str = std::env::var("SMH_OCR_BENCH_CORPUS_DIR").unwrap_or_else(|_| {
            panic!(
                "SMH_OCR_BENCH_CORPUS_DIR is not set. Run with:\n  $env:SMH_OCR_BENCH_CORPUS_DIR='<path-to-corpus>'; cargo test -p smh-plugin-windows-gui-read --profile staging-opt --locked --offline bench_step53a_ocr_preprocessing_corpus -- --ignored --nocapture"
            )
        });
        let corpus_dir = std::path::PathBuf::from(&corpus_dir_str);
        let manifest_path = corpus_dir.join("manifest.json");
        let manifest_raw = std::fs::read_to_string(&manifest_path).unwrap_or_else(|e| {
            panic!(
                "failed to read manifest at {}: {e}",
                manifest_path.display()
            )
        });
        let manifest: Vec<Value> = serde_json::from_str(&manifest_raw).unwrap();
        assert!(!manifest.is_empty(), "OCR benchmark manifest is empty");
        let ocr = WinRtOcrBackend;

        let configs: Vec<(&str, OcrPreprocessConfig, crate::codec::ResizeFilter)> = vec![
            (
                "raw",
                OcrPreprocessConfig::default(),
                crate::codec::ResizeFilter::Bilinear,
            ),
            (
                "pad16_only",
                OcrPreprocessConfig {
                    scale: 1.0,
                    padding_px: 16,
                    border: OcrBorderMode::Corner,
                },
                crate::codec::ResizeFilter::Bilinear,
            ),
            (
                "scale2x_only_catmull",
                OcrPreprocessConfig {
                    scale: 2.0,
                    padding_px: 0,
                    border: OcrBorderMode::Corner,
                },
                crate::codec::ResizeFilter::CatmullRom,
            ),
            (
                "scale1.5_pad16_catmull",
                OcrPreprocessConfig {
                    scale: 1.5,
                    padding_px: 16,
                    border: OcrBorderMode::Corner,
                },
                crate::codec::ResizeFilter::CatmullRom,
            ),
            (
                "scale2x_pad16_bilinear",
                OcrPreprocessConfig {
                    scale: 2.0,
                    padding_px: 16,
                    border: OcrBorderMode::Corner,
                },
                crate::codec::ResizeFilter::Bilinear,
            ),
            (
                "scale2x_pad16_catmull",
                OcrPreprocessConfig {
                    scale: 2.0,
                    padding_px: 16,
                    border: OcrBorderMode::Corner,
                },
                crate::codec::ResizeFilter::CatmullRom,
            ),
        ];

        fn lev(a: &str, b: &str) -> usize {
            let av: Vec<char> = a.chars().collect();
            let bv: Vec<char> = b.chars().collect();
            if av == bv {
                return 0;
            }
            if av.is_empty() {
                return bv.len();
            }
            if bv.is_empty() {
                return av.len();
            }
            let mut prev: Vec<usize> = (0..=bv.len()).collect();
            for (i, ca) in av.iter().enumerate() {
                let mut curr = vec![i + 1];
                for (j, cb) in bv.iter().enumerate() {
                    let cost = usize::from(ca != cb);
                    curr.push((curr[j] + 1).min(prev[j + 1] + 1).min(prev[j] + cost));
                }
                prev = curr;
            }
            prev[bv.len()]
        }
        fn pct(vals: &[f64], p: f64) -> f64 {
            let mut s = vals.to_vec();
            s.sort_by(|a, b| a.partial_cmp(b).unwrap());
            let idx = ((s.len() - 1) as f64 * p / 100.0).round() as usize;
            s[idx.min(s.len() - 1)]
        }

        let first_png =
            std::fs::read(corpus_dir.join(manifest[0]["file"].as_str().unwrap())).unwrap();
        let t_cold = Instant::now();
        let img0 = decode_png_bounded(&first_png).unwrap();
        let (img0_p, _) = apply_ocr_preprocess(
            img0,
            OcrPreprocessConfig {
                scale: 2.0,
                padding_px: 16,
                border: OcrBorderMode::Corner,
            },
            crate::codec::ResizeFilter::CatmullRom,
            4096,
        )
        .unwrap();
        let _ = ocr.recognize_rgb(&img0_p, Some("en-US"), 5000).unwrap();
        println!(
            "RUST_COLD_FIRST_CALL_2X_PAD16_MS={:.2}",
            t_cold.elapsed().as_secs_f64() * 1000.0
        );

        for (name, cfg, filt) in configs {
            let (mut exact_raw_all, mut exact_raw_sup, mut exact_trim_all, mut exact_trim_sup) =
                (0usize, 0usize, 0usize, 0usize);
            let (mut exact_en_tiny, mut exact_en_dense, mut exact_edge_sup) =
                (0usize, 0usize, 0usize);
            let (mut exact_ja_raw, mut exact_ja_norm, mut total_sup, mut total_unsup) =
                (0usize, 0usize, 0usize, 0usize);
            let (mut edits_raw_sup, mut chars_raw_sup, mut edits_trim_sup, mut chars_trim_sup) =
                (0usize, 0usize, 0usize, 0usize);
            let (mut edits_ja_norm, mut chars_ja_norm) = (0usize, 0usize);
            let (mut prep_ms_v, mut ocr_ms_v, mut tot_ms_v) = (Vec::new(), Vec::new(), Vec::new());

            for item in &manifest {
                let png_bytes =
                    std::fs::read(corpus_dir.join(item["file"].as_str().unwrap())).unwrap();
                let lang = item["lang"].as_str().unwrap();
                let bucket = item["bucket"].as_str().unwrap();
                let truth_raw = item["truth"].as_str().unwrap();
                let truth_trim = truth_raw.trim();
                let req_lang = if lang == "ja" { "ja" } else { "en-US" };

                let t_tot = Instant::now();
                let img = decode_png_bounded(&png_bytes).unwrap();
                let t_p = Instant::now();
                let (pre_img, _) = apply_ocr_preprocess(img, cfg, filt, 4096).unwrap();
                let p_ms = t_p.elapsed().as_secs_f64() * 1000.0;
                let t_o = Instant::now();
                let res = ocr.recognize_rgb(&pre_img, Some(req_lang), 5000).unwrap();
                let o_ms = t_o.elapsed().as_secs_f64() * 1000.0;
                let tot_ms = t_tot.elapsed().as_secs_f64() * 1000.0;

                prep_ms_v.push(p_ms);
                ocr_ms_v.push(o_ms);
                tot_ms_v.push(tot_ms);

                let pred_raw: String = res
                    .lines
                    .iter()
                    .map(|l| l.text.as_str())
                    .collect::<Vec<_>>()
                    .join("\n");
                let pred_trim = pred_raw.trim();
                let is_sup = !lang.starts_with("fa") && bucket != "mixed_en_fa";
                if is_sup {
                    total_sup += 1;
                } else {
                    total_unsup += 1;
                }
                if pred_raw == truth_raw {
                    exact_raw_all += 1;
                    if is_sup {
                        exact_raw_sup += 1;
                    }
                    if bucket == "ja_ui" {
                        exact_ja_raw += 1;
                    }
                }
                if pred_trim == truth_trim {
                    exact_trim_all += 1;
                    if is_sup {
                        exact_trim_sup += 1;
                    }
                    if bucket == "en_tiny_ui" {
                        exact_en_tiny += 1;
                    }
                    if bucket == "en_dense_mono" {
                        exact_en_dense += 1;
                    }
                    if bucket == "edge_contrast" && !lang.starts_with("fa") {
                        exact_edge_sup += 1;
                    }
                }
                if is_sup {
                    edits_raw_sup += lev(truth_raw, &pred_raw);
                    chars_raw_sup += truth_raw.chars().count().max(1);
                    edits_trim_sup += lev(truth_trim, pred_trim);
                    chars_trim_sup += truth_trim.chars().count().max(1);
                }
                if bucket == "ja_ui" {
                    let tn: String = truth_trim.chars().filter(|c| !c.is_whitespace()).collect();
                    let pn: String = pred_trim.chars().filter(|c| !c.is_whitespace()).collect();
                    if tn == pn {
                        exact_ja_norm += 1;
                    }
                    edits_ja_norm += lev(&tn, &pn);
                    chars_ja_norm += tn.chars().count().max(1);
                }
            }
            println!(
                "MODE={name} total={} sup={total_sup} unsup={total_unsup} exact_raw_all={exact_raw_all} exact_raw_sup={exact_raw_sup}/{total_sup}(cer={:.4}) exact_trim_all={exact_trim_all} exact_trim_sup={exact_trim_sup}/{total_sup}(cer={:.4}) en_tiny_trim={exact_en_tiny}/10 en_dense_trim={exact_en_dense}/10 edge_sup_trim={exact_edge_sup}/9 ja_raw={exact_ja_raw}/10 ja_norm={exact_ja_norm}/10(cer={:.4}) prep_p50={:.2}ms ocr_p50={:.2}ms tot_p50={:.2}ms tot_p95={:.2}ms",
                manifest.len(),
                edits_raw_sup as f64 / chars_raw_sup.max(1) as f64,
                edits_trim_sup as f64 / chars_trim_sup.max(1) as f64,
                edits_ja_norm as f64 / chars_ja_norm.max(1) as f64,
                pct(&prep_ms_v, 50.0),
                pct(&ocr_ms_v, 50.0),
                pct(&tot_ms_v, 50.0),
                pct(&tot_ms_v, 95.0),
            );
        }
    }
}
