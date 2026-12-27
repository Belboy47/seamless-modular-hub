//! SMH Windows-first read-only GUI inspection external plugin (`windows_gui_read`).
//!
//! Supported operations:
//! - `list_displays`: enumerates displays with physical-pixel geometry and DPI/scale metadata.
//! - `list_windows`: enumerates visible windows with physical-pixel bounds, DPI, and display ID.
//! - `capture_screen`: captures an explicit display or window target as bounded PNG or JPEG
//!   staged via `SMH_ARTIFACT_STAGING_DIR` + `smh_artifact_stage`.
//!
//! Mutating mouse/keyboard/clipboard operations are intentionally NOT implemented here and
//! belong to a separate, separately consented future capability (`windows_gui_input`).

mod codec;
mod gpu_capture;
mod mock;
mod msaa;
mod ocr;
mod step50c;
mod uia;
mod win32;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    io::{self, BufRead, Write},
    path::Path,
};
use win32::GuiBackend;

/// Default maximum encoded image size (2 MiB, matching SMH's `read_plugin_image` cap).
const DEFAULT_MAX_CAPTURE_BYTES: usize = 2 * 1024 * 1024;
/// Hard ceiling matching SMH's `MAX_ARTIFACT_BYTES` (8 MiB).
const HARD_MAX_CAPTURE_BYTES: usize = 8 * 1024 * 1024;
/// Raw byte chunk size of SMH's `read_plugin_artifact` (32 KiB).
const ARTIFACT_CHUNK_RAW_BYTES: usize = 32 * 1024;

/// Computes a deterministic SHA-256 hex digest over the post-crop/post-resize RGB24 frame.
/// Stateless and caller-carried: no pixel buffer is retained across plugin invocations.
fn compute_frame_sha256(img: &codec::RawRgbImage) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"smh_frame_rgb24_v1:");
    hasher.update(img.width.to_le_bytes());
    hasher.update(img.height.to_le_bytes());
    hasher.update(&img.rgb);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn parse_previous_frame_sha256(args: &Value) -> Result<Option<String>, String> {
    match args.get("previous_frame_sha256") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(
                    "previous_frame_sha256 must be a 64-character hex SHA-256 string".into(),
                );
            }
            Ok(Some(trimmed.to_ascii_lowercase()))
        }
        _ => Err("previous_frame_sha256 must be a 64-character hex SHA-256 string".into()),
    }
}

fn parse_skip_stage_if_unchanged(args: &Value) -> Result<bool, String> {
    match args.get("skip_stage_if_unchanged") {
        None | Some(Value::Null) => Ok(true),
        Some(Value::Bool(b)) => Ok(*b),
        _ => Err("skip_stage_if_unchanged must be a boolean".into()),
    }
}

fn handle_op(
    backend: &dyn GuiBackend,
    op: &str,
    args: &Value,
    staging_dir: Option<&Path>,
) -> Result<Value, String> {
    match op {
        "init" => Ok(json!({
            "initialized": true,
            "backend": backend.backend_kind(),
            "read_only": true
        })),
        "health" => Ok(json!({
            "status": "healthy",
            "detail": format!("windows_gui_read ready ({})", backend.backend_kind())
        })),
        "shutdown" => Ok(json!({ "shutdown": true })),
        "list_displays" => {
            let displays = backend.list_displays()?;
            Ok(json!({
                "backend": backend.backend_kind(),
                "coordinate_space": "physical_pixels",
                "displays": displays
            }))
        }
        "list_windows" => {
            let windows = backend.list_windows()?;
            Ok(json!({
                "backend": backend.backend_kind(),
                "coordinate_space": "physical_pixels",
                "windows": windows
            }))
        }
        "capture_screen" => handle_capture(backend, args, staging_dir),
        "inspect_window_text" => handle_inspect_window_text(backend, args),
        "verify_control_value" => handle_verify_control_value(backend, args),
        "inspect_control_state" => handle_inspect_control_state(backend, args),
        "find_element" => step50c::handle_find_element(backend, args),
        "capture_element" => step50c::handle_capture_element(backend, args, staging_dir),
        "wait_for_ui_state" => step50c::handle_wait_for_ui_state(backend, args),
        "list_ocr_languages" => ocr::handle_list_ocr_languages(),
        "ocr_read" => ocr::handle_ocr_read(backend, args, staging_dir),
        "list_capture_backends" => gpu_capture::handle_list_capture_backends(),
        other => Err(format!("unsupported operation: {other}")),
    }
}

pub(crate) fn parse_optional_crop_rect(args: &Value) -> Result<Option<win32::RectPx>, String> {
    let Some(val) = args.get("crop_rect_px") else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let Some(obj) = val.as_object() else {
        return Err("crop_rect_px must be a JSON object {x, y, width, height}".into());
    };
    let x = obj
        .get("x")
        .and_then(Value::as_i64)
        .and_then(|v| i32::try_from(v).ok())
        .ok_or_else(|| "crop_rect_px.x must be a valid 32-bit integer".to_string())?;
    let y = obj
        .get("y")
        .and_then(Value::as_i64)
        .and_then(|v| i32::try_from(v).ok())
        .ok_or_else(|| "crop_rect_px.y must be a valid 32-bit integer".to_string())?;
    let width = obj
        .get("width")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .filter(|&v| v > 0)
        .ok_or_else(|| "crop_rect_px.width must be a positive 32-bit integer".to_string())?;
    let height = obj
        .get("height")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .filter(|&v| v > 0)
        .ok_or_else(|| "crop_rect_px.height must be a positive 32-bit integer".to_string())?;
    let _ = (x as i64)
        .checked_add(width as i64)
        .ok_or_else(|| "crop_rect_px x + width overflow".to_string())?;
    let _ = (y as i64)
        .checked_add(height as i64)
        .ok_or_else(|| "crop_rect_px y + height overflow".to_string())?;
    Ok(Some(win32::RectPx { x, y, width, height }))
}

pub(crate) fn translate_crop_rect_to_target(
    crop: &win32::RectPx,
    target_bounds: &win32::RectPx,
    image_w: u32,
    image_h: u32,
) -> Result<(u32, u32, u32, u32), String> {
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
    let rel_x = u32::try_from(rel_x_i64).map_err(|_| "crop relative x overflow".to_string())?;
    let rel_y = u32::try_from(rel_y_i64).map_err(|_| "crop relative y overflow".to_string())?;
    if rel_x.checked_add(crop.width).is_none_or(|e| e > image_w)
        || rel_y.checked_add(crop.height).is_none_or(|e| e > image_h)
    {
        return Err(format!(
            "crop_rect_px relative region ({rel_x},{rel_y} {}x{}) exceeds captured buffer ({image_w}x{image_h})",
            crop.width, crop.height
        ));
    }
    Ok((rel_x, rel_y, crop.width, crop.height))
}

pub(crate) fn handle_capture(
    backend: &dyn GuiBackend,
    args: &Value,
    staging_dir: Option<&Path>,
) -> Result<Value, String> {
    let Some(stage_dir) = staging_dir else {
        return Err(
            "artifact staging directory (SMH_ARTIFACT_STAGING_DIR) is not available".into(),
        );
    };
    let Some(target_type) = args.get("target_type").and_then(Value::as_str) else {
        return Err(
            "capture_screen requires explicit target_type ('display', 'desktop', or 'window')"
                .into(),
        );
    };

    let format = args.get("format").and_then(Value::as_str).unwrap_or("png");
    let (ext, mime_type) = match format {
        "png" => ("png", "image/png"),
        "jpeg" | "jpg" => ("jpg", "image/jpeg"),
        other => {
            return Err(format!(
                "unsupported format '{other}' (expected 'png' or 'jpeg')"
            ));
        }
    };

    let quality = match args.get("quality") {
        None | Some(Value::Null) => 80u8,
        Some(v) => match v.as_u64() {
            Some(q) if (1..=100).contains(&q) => q as u8,
            _ => return Err("quality must be an integer between 1 and 100".into()),
        },
    };

    let jpeg_subsampling = match args.get("jpeg_subsampling") {
        None | Some(Value::Null) => codec::JpegSubsampling::Sub420,
        Some(v) => {
            if ext == "png" {
                return Err("jpeg_subsampling is only supported when format is 'jpeg'".into());
            }
            let raw = v
                .as_str()
                .ok_or_else(|| "jpeg_subsampling must be '420' or '444'".to_string())?;
            codec::JpegSubsampling::parse(raw)?
        }
    };

    let max_width = match args.get("max_width") {
        None | Some(Value::Null) => None,
        Some(v) => match v.as_u64() {
            Some(w) if (1..=4096).contains(&w) => Some(w as u32),
            _ => return Err("max_width must be an integer between 1 and 4096".into()),
        },
    };
    let max_height = match args.get("max_height") {
        None | Some(Value::Null) => None,
        Some(v) => match v.as_u64() {
            Some(h) if (1..=4096).contains(&h) => Some(h as u32),
            _ => return Err("max_height must be an integer between 1 and 4096".into()),
        },
    };

    let crop_rect_px = parse_optional_crop_rect(args)?;
    let max_bytes = match args.get("max_bytes") {
        None | Some(Value::Null) => DEFAULT_MAX_CAPTURE_BYTES,
        Some(v) => match v.as_u64() {
            Some(b) if (1..=HARD_MAX_CAPTURE_BYTES as u64).contains(&b) => b as usize,
            _ => {
                return Err(format!(
                    "max_bytes must be an integer between 1 and {HARD_MAX_CAPTURE_BYTES}"
                ));
            }
        },
    };

    let resize_filter = match args.get("resize_filter") {
        None | Some(Value::Null) => codec::ResizeFilter::Bilinear,
        Some(Value::String(s)) => codec::ResizeFilter::parse(s)?,
        _ => return Err("resize_filter must be a string ('nearest', 'box', 'bilinear', 'catmull_rom', or 'lanczos3')".into()),
    };
    let previous_frame_sha256 = parse_previous_frame_sha256(args)?;
    let skip_stage_if_unchanged = parse_skip_stage_if_unchanged(args)?;
    let backend_req = gpu_capture::parse_capture_backend_request(args)?;
    let t_total = std::time::Instant::now();
    let t_capture = std::time::Instant::now();
    let (frame, direct_region_capture, backend_meta) = match target_type {
        "display" => {
            let Some(display_id) = args
                .get("display_id")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            else {
                return Err("target_type 'display' requires non-empty display_id".into());
            };
            gpu_capture::capture_display_with_backend(
                backend,
                display_id,
                crop_rect_px.as_ref(),
                backend_req,
            )?
        }
        "desktop" => gpu_capture::capture_desktop_with_backend(
            backend,
            crop_rect_px.as_ref(),
            backend_req,
        )?,
        "window" => {
            let Some(hwnd) = args.get("hwnd").and_then(Value::as_u64).filter(|&h| h > 0) else {
                return Err("target_type 'window' requires positive integer hwnd".into());
            };
            if let Some(expected_pid) = args.get("expected_pid").and_then(Value::as_u64) {
                let windows = backend.list_windows()?;
                let win = windows
                    .into_iter()
                    .find(|w| w.hwnd == hwnd)
                    .ok_or_else(|| format!("target window hwnd {hwnd} not found"))?;
                if win.pid as u64 != expected_pid {
                    return Err(format!(
                        "target window hwnd {hwnd} pid mismatch: expected {expected_pid}, actual {}",
                        win.pid
                    ));
                }
            }
            let (f, m) = gpu_capture::capture_window_with_backend(backend, hwnd, backend_req)?;
            (f, false, m)
        }
        other => {
            return Err(format!(
                "invalid target_type '{other}' (expected 'display', 'desktop', or 'window')"
            ));
        }
    };

    let capture_ms = t_capture.elapsed().as_millis() as u64;
    let source_width_px = if direct_region_capture {
        frame.target_bounds_px.width
    } else {
        frame.image.width
    };
    let source_height_px = if direct_region_capture {
        frame.target_bounds_px.height
    } else {
        frame.image.height
    };
    if crop_rect_px.is_some() {
        win32::ensure_verified_physical_mapping(&frame, "capture_screen crop")?;
    }
    let window_geometry = frame.window_geometry.clone();
    let t_crop = std::time::Instant::now();
    let (cropped_img, origin_x, origin_y) = if let Some(ref crop) = crop_rect_px {
        if direct_region_capture {
            (frame.image, crop.x, crop.y)
        } else {
            let (rx, ry, cw, ch) = translate_crop_rect_to_target(
                crop,
                &frame.target_bounds_px,
                source_width_px,
                source_height_px,
            )?;
            let cropped = frame.image.crop(rx, ry, cw, ch)?;
            (cropped, crop.x, crop.y)
        }
    } else {
        (frame.image, frame.target_bounds_px.x, frame.target_bounds_px.y)
    };
    let crop_ms = if direct_region_capture {
        0
    } else {
        t_crop.elapsed().as_millis() as u64
    };
    let pre_scale_width_px = cropped_img.width;
    let pre_scale_height_px = cropped_img.height;
    let t_downscale = std::time::Instant::now();
    let scaled = cropped_img.downscale_if_needed_with_filter(max_width, max_height, resize_filter)?;
    let downscale_ms = t_downscale.elapsed().as_millis() as u64;
    let scale_x = pre_scale_width_px as f64 / scaled.width as f64;
    let scale_y = pre_scale_height_px as f64 / scaled.height as f64;
    let t_hash = std::time::Instant::now();
    let frame_sha256 = compute_frame_sha256(&scaled);
    let hash_ms = t_hash.elapsed().as_millis() as u64;
    let unchanged = previous_frame_sha256.as_deref() == Some(frame_sha256.as_str());
    let artifact_skipped = unchanged && skip_stage_if_unchanged;

    let (encoded_bytes, estimated_artifact_chunks, encode_ms, stage_write_ms, staged_filename) =
        if artifact_skipped {
            (0usize, 0usize, 0u64, 0u64, None)
        } else {
            let t_encode = std::time::Instant::now();
            let encoded = if ext == "png" {
                codec::encode_png(&scaled)?
            } else {
                codec::encode_jpeg_with_subsampling(&scaled, quality, jpeg_subsampling)?
            };
            let encode_ms = t_encode.elapsed().as_millis() as u64;
            let estimated_artifact_chunks =
                encoded.len().div_ceil(ARTIFACT_CHUNK_RAW_BYTES).max(1);

            if encoded.len() > max_bytes {
                return Err(format!(
                    "encoded {format} capture ({} bytes) exceeds max_bytes limit ({max_bytes}); reduce dimensions (max_width/max_height) or use format='jpeg'",
                    encoded.len()
                ));
            }

            let filename = format!("capture.{ext}");
            let t_stage_write = std::time::Instant::now();
            fs::write(stage_dir.join(&filename), &encoded)
                .map_err(|e| format!("failed to write staged capture: {e}"))?;
            let stage_write_ms = t_stage_write.elapsed().as_millis() as u64;
            (
                encoded.len(),
                estimated_artifact_chunks,
                encode_ms,
                stage_write_ms,
                Some(filename),
            )
        };
    let capture_method = match (backend_meta.actual_backend, target_type) {
        ("gdi", "window") => "gdi_print_window",
        ("gdi", _) => "gdi_bitblt",
        ("gdi_dib_section", "window") => "gdi_dib_section_print_window",
        ("gdi_dib_section", _) => "gdi_dib_section_bitblt",
        ("wgc" | "wgc_mock", "window") => "wgc_create_for_window",
        ("wgc" | "wgc_mock", _) => "wgc_create_for_monitor",
        ("dxgi" | "dxgi_mock", _) => "dxgi_desktop_duplication",
        (_, "window") => "gdi_print_window",
        _ => "gdi_bitblt",
    };

    let mut out = json!({
        "backend": backend.backend_kind(),
        "target_type": target_type,
        "display_id": frame.display_id,
        "hwnd": frame.hwnd,
        "coordinate_space": "physical_pixels",
                "target_bounds_px": frame.target_bounds_px,
        "source_bounds_px": frame.target_bounds_px,
        "source_width_px": source_width_px,
        "source_height_px": source_height_px,
        "crop_rect_px": crop_rect_px,
        "capture_width_px": scaled.width,
        "capture_height_px": scaled.height,
        "encoded_width_px": scaled.width,
        "encoded_height_px": scaled.height,
        "coordinate_mapping": {
            "origin_screen_px": { "x": origin_x, "y": origin_y },
            "scale_x": scale_x,
            "scale_y": scale_y,
            "status": window_geometry.as_ref().map(|g| g.coordinate_mapping_status).unwrap_or("verified"),
            "reliable": window_geometry.as_ref().map(|g| g.coordinate_mapping_reliable).unwrap_or(true),
            "recommended_backend": window_geometry.as_ref().and_then(|g| g.recommended_backend),
            "note": window_geometry.as_ref().and_then(|g| g.coordinate_mapping_note.as_deref())
        },
        "dpi_x": frame.dpi_x,
        "dpi_y": frame.dpi_y,
        "scale_factor": frame.scale_factor,
        "format": if ext == "png" { "png" } else { "jpeg" },
        "jpeg_subsampling": if ext == "png" { Value::Null } else { json!(jpeg_subsampling.as_str()) },
        "resize_filter": resize_filter.as_str(),
        "frame_sha256": frame_sha256,
        "unchanged": unchanged,
        "artifact_skipped": artifact_skipped,
        "encoded_bytes": encoded_bytes,
        "artifact_chunk_bytes": ARTIFACT_CHUNK_RAW_BYTES,
        "estimated_artifact_chunks": estimated_artifact_chunks,
        "capture_method": capture_method,
        "capture_backend": backend_meta,
        "direct_region_capture": direct_region_capture,
        "timings_ms": {
            "capture_ms": capture_ms,
            "crop_ms": crop_ms,
            "downscale_ms": downscale_ms,
            "hash_ms": hash_ms,
            "encode_ms": encode_ms,
            "stage_write_ms": stage_write_ms,
            "total_ms": t_total.elapsed().as_millis() as u64
        }
    });
    if let (Some(geom), Some(obj)) = (window_geometry, out.as_object_mut()) {
        obj.insert("window_geometry".into(), json!(geom));
    }
    if let (Some(filename), Some(obj)) = (staged_filename, out.as_object_mut()) {
        obj.insert(
            "smh_artifact_stage".into(),
            json!({
                "file": filename,
                "mime_type": mime_type
            }),
        );
    }
    Ok(out)
}

pub(crate) fn enforce_window_scope_with_env(
    hwnd: u64,
    scope_env: Option<&str>,
    allowed_hwnd_env: Option<&str>,
    allowed_pid_env: Option<&str>,
) -> Result<Option<u32>, String> {
    let scope = scope_env
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("desktop")
        .to_ascii_lowercase();
    match scope.as_str() {
        "desktop" => Ok(None),
        "window" | "single_window" => {
            let allowed_hwnd = allowed_hwnd_env
                .and_then(|s| s.trim().parse::<u64>().ok())
                .filter(|&h| h > 0)
                .ok_or_else(|| {
                    "single-window scope active but SMH_GUI_INPUT_ALLOWED_HWND is missing or invalid"
                        .to_string()
                })?;
            if hwnd != allowed_hwnd {
                return Err(format!(
                    "hwnd {hwnd} is outside pinned single-window scope (allowed hwnd: {allowed_hwnd})"
                ));
            }
            let allowed_pid = match allowed_pid_env.map(str::trim).filter(|s| !s.is_empty()) {
                Some(raw) => {
                    let pid = raw.parse::<u32>().map_err(|_| {
                        "single-window scope active but SMH_GUI_INPUT_ALLOWED_PID is invalid"
                            .to_string()
                    })?;
                    Some(pid)
                }
                None => None,
            };
            Ok(allowed_pid)
        }
        other => Err(format!(
            "unsupported SMH_GUI_INPUT_SCOPE '{other}' (expected 'desktop', 'window', or 'single_window')"
        )),
    }
}

fn handle_inspect_window_text(
    backend: &dyn GuiBackend,
    args: &Value,
) -> Result<Value, String> {
    let Some(hwnd) = args.get("hwnd").and_then(Value::as_u64).filter(|&h| h > 0) else {
        return Err("inspect_window_text requires positive integer hwnd".into());
    };

    let scope_env = env::var("SMH_GUI_INPUT_SCOPE").ok();
    let allowed_hwnd_env = env::var("SMH_GUI_INPUT_ALLOWED_HWND").ok();
    let allowed_pid_env = env::var("SMH_GUI_INPUT_ALLOWED_PID").ok();
    let scope_pid = enforce_window_scope_with_env(
        hwnd,
        scope_env.as_deref(),
        allowed_hwnd_env.as_deref(),
        allowed_pid_env.as_deref(),
    )?;

    let arg_expected_pid = match args.get("expected_pid") {
        None | Some(Value::Null) => None,
        Some(v) => match v.as_u64().and_then(|p| u32::try_from(p).ok()).filter(|&p| p > 0) {
            Some(p) => Some(p),
            None => return Err("expected_pid must be a positive 32-bit integer".into()),
        },
    };
    if let (Some(sp), Some(ap)) = (scope_pid, arg_expected_pid) {
        if sp != ap {
            return Err(format!(
                "expected_pid {ap} does not match pinned single-window scope pid {sp}"
            ));
        }
    }
    let expected_pid = arg_expected_pid.or(scope_pid);

    let max_nodes = match args.get("max_nodes") {
        None | Some(Value::Null) => uia::DEFAULT_MAX_NODES,
        Some(v) => match v.as_u64() {
            Some(n) if (1..=uia::HARD_MAX_NODES as u64).contains(&n) => n as usize,
            _ => {
                return Err(format!(
                    "max_nodes must be an integer between 1 and {}",
                    uia::HARD_MAX_NODES
                ));
            }
        },
    };
    let max_text_chars = match args.get("max_text_chars") {
        None | Some(Value::Null) => uia::DEFAULT_MAX_TEXT_CHARS,
        Some(v) => match v.as_u64() {
            Some(n) if (1..=uia::HARD_MAX_TEXT_CHARS as u64).contains(&n) => n as usize,
            _ => {
                return Err(format!(
                    "max_text_chars must be an integer between 1 and {}",
                    uia::HARD_MAX_TEXT_CHARS
                ));
            }
        },
    };
    let max_total_chars = match args.get("max_total_chars") {
        None | Some(Value::Null) => uia::DEFAULT_MAX_TOTAL_CHARS,
        Some(v) => match v.as_u64() {
            Some(n) if (100..=uia::HARD_MAX_TOTAL_CHARS as u64).contains(&n) => n as usize,
            _ => {
                return Err(format!(
                    "max_total_chars must be an integer between 100 and {}",
                    uia::HARD_MAX_TOTAL_CHARS
                ));
            }
        },
    };
    let timeout_ms = match args.get("timeout_ms") {
        None | Some(Value::Null) => uia::DEFAULT_TIMEOUT_MS,
        Some(v) => match v.as_u64() {
            Some(ms) if (uia::MIN_TIMEOUT_MS..=uia::HARD_TIMEOUT_MS).contains(&ms) => ms,
            _ => {
                return Err(format!(
                    "timeout_ms must be an integer between {} and {}",
                    uia::MIN_TIMEOUT_MS,
                    uia::HARD_TIMEOUT_MS
                ));
            }
        },
    };
    let include_offscreen = match args.get("include_offscreen") {
        None | Some(Value::Null) => false,
        Some(v) => match v.as_bool() {
            Some(b) => b,
            None => return Err("include_offscreen must be a boolean".into()),
        },
    };
    let format = match args.get("format") {
        None | Some(Value::Null) => "json",
        Some(v) => match v.as_str() {
            Some("json") => "json",
            Some("compact") => "compact",
            _ => return Err("format must be 'json' or 'compact'".into()),
        },
    };

    let include_control_states = match args.get("include_control_states") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err("include_control_states must be a boolean".into()),
    };

    let interactive_only = match args.get("interactive_only") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err("interactive_only must be a boolean".into()),
    };
    let roles: Vec<String> = match args.get("roles") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(arr)) => {
            if arr.is_empty() {
                return Err("roles must be a non-empty array of role names".into());
            }
            if arr.len() > 16 {
                return Err("roles must contain at most 16 entries".into());
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item
                    .as_str()
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                    .ok_or_else(|| "roles entries must be non-empty strings".to_string())?;
                out.push(s.to_string());
            }
            out
        }
        Some(_) => return Err("roles must be an array of non-empty strings".into()),
    };
    let name_contains = match args.get("name_contains") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                return Err("name_contains must be a non-empty string".into());
            }
            Some(t.to_string())
        }
        Some(_) => return Err("name_contains must be a non-empty string".into()),
    };
    let automation_id = match args.get("automation_id") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                return Err("automation_id must be a non-empty string".into());
            }
            Some(t.to_string())
        }
        Some(_) => return Err("automation_id must be a non-empty string".into()),
    };
    let root_selector = match args.get("root_selector") {
        None | Some(Value::Null) => None,
        Some(Value::Object(obj)) => {
            for k in obj.keys() {
                if !matches!(k.as_str(), "role" | "name" | "automation_id") {
                    return Err(format!("unsupported root_selector field: {k}"));
                }
            }
            let parse_opt_str = |key: &str| -> Result<Option<String>, String> {
                match obj.get(key) {
                    None | Some(Value::Null) => Ok(None),
                    Some(Value::String(v)) => {
                        let t = v.trim();
                        if t.is_empty() {
                            return Err(format!("root_selector.{key} must be a non-empty string"));
                        }
                        Ok(Some(t.to_string()))
                    }
                    Some(_) => Err(format!("root_selector.{key} must be a string")),
                }
            };
            let role = parse_opt_str("role")?
                .ok_or_else(|| "root_selector.role is required and must be a non-empty string".to_string())?;
            let sel = uia::UiaRootSelector {
                role,
                name: parse_opt_str("name")?,
                automation_id: parse_opt_str("automation_id")?,
            };
            Some(sel)
        }
        Some(_) => return Err("root_selector must be an object".into()),
    };

    let previous_snapshot_id = match args.get("previous_snapshot_id") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| "previous_snapshot_id must be a string".to_string())?
                .trim();
            if s.is_empty() {
                return Err("previous_snapshot_id must not be empty".to_string());
            }
            Some(s.to_string())
        }
    };
    let include_refs = match args.get("include_refs") {
        None | Some(Value::Null) => previous_snapshot_id.is_some(),
        Some(v) => {
            let b = v
                .as_bool()
                .ok_or_else(|| "include_refs must be a boolean".to_string())?;
            if !b && previous_snapshot_id.is_some() {
                return Err(
                    "previous_snapshot_id requires include_refs=true (or omit include_refs)"
                        .to_string(),
                );
            }
            b
        }
    };
    let ref_ttl_ms = match args.get("ref_ttl_ms") {
        None | Some(Value::Null) => smh_windows_uia_patterns::snapshots::DEFAULT_SNAPSHOT_TTL_MS,
        Some(v) => {
            let ms = v
                .as_u64()
                .ok_or_else(|| "ref_ttl_ms must be a positive integer".to_string())?;
            if !(smh_windows_uia_patterns::snapshots::MIN_SNAPSHOT_TTL_MS
                ..=smh_windows_uia_patterns::snapshots::MAX_SNAPSHOT_TTL_MS)
                .contains(&ms)
            {
                return Err(format!(
                    "ref_ttl_ms must be within {}..={}",
                    smh_windows_uia_patterns::snapshots::MIN_SNAPSHOT_TTL_MS,
                    smh_windows_uia_patterns::snapshots::MAX_SNAPSHOT_TTL_MS
                ));
            }
            ms
        }
    };

    let use_cache = match args.get("use_cache") {
        None | Some(Value::Null) => false,
        Some(v) => v.as_bool().ok_or_else(|| "use_cache must be a boolean".to_string())?,
    };
    let opts = uia::InspectWindowOptions {
        expected_pid,
        max_nodes,
        max_text_chars,
        max_total_chars,
        timeout_ms,
        include_offscreen,
        include_control_states,
        include_refs,
        interactive_only,
        roles,
        name_contains,
        automation_id,
        root_selector,
        use_cache,
    };

    let result = backend.inspect_window_text(hwnd, &opts)?;
    let backend_label = if backend.backend_kind() == "windows_win32_gdi" {
        "windows_win32_uia"
    } else {
        backend.backend_kind()
    };

    if include_refs {
        use smh_windows_uia_patterns::snapshots::{
            compute_snapshot_diff, default_snapshot_dir, generate_snapshot_id,
            load_baseline_snapshot, now_epoch_ms, query_process_creation_time_100ns, save_snapshot,
            SnapshotDiffOutcome, SnapshotQuerySignature, SnapshotRefRecord, SnapshotResolveError,
            UiSnapshot, SNAPSHOT_OWNER_TAG, SNAPSHOT_SCHEMA_VERSION,
        };
        let dir = default_snapshot_dir();
        let now_ms = now_epoch_ms();
        let snapshot_id = generate_snapshot_id(now_ms);
        let expires_at_ms = now_ms.saturating_add(ref_ttl_ms);
        let live_proc_creation = if backend.backend_kind() == "mock_synthetic" {
            None
        } else {
            query_process_creation_time_100ns(result.window.pid)
        };
        let sig = SnapshotQuerySignature {
            include_offscreen: opts.include_offscreen,
            include_control_states: opts.include_control_states,
            interactive_only: opts.interactive_only,
            roles: opts.roles.clone(),
            name_contains: opts.name_contains.clone(),
            automation_id: opts.automation_id.clone(),
            root_selector: opts.root_selector.as_ref().map(|r| {
                format!(
                    "{}|{}|{}",
                    r.role.trim().to_ascii_lowercase(),
                    r.name.as_deref().unwrap_or(""),
                    r.automation_id.as_deref().unwrap_or("")
                )
            }),
            max_nodes: opts.max_nodes,
            max_text_chars: opts.max_text_chars,
            max_total_chars: opts.max_total_chars,
        }
        .canonicalize();

        let refs: Vec<SnapshotRefRecord> = result
            .nodes
            .iter()
            .filter_map(|n| {
                let ref_id = n.ref_id.clone()?;
                Some(SnapshotRefRecord {
                    ref_id,
                    role: n.role.clone(),
                    name: if n.name.is_empty() { None } else { Some(n.name.clone()) },
                    automation_id: n.automation_id.clone(),
                    runtime_id: n.runtime_id.clone(),
                    bounds_px: [
                        n.bounds_px.x,
                        n.bounds_px.y,
                        n.bounds_px.width as i32,
                        n.bounds_px.height as i32,
                    ],
                    is_enabled: n.enabled,
                    focused: n.focused,
                    toggle_state: n.toggle_state.clone(),
                    is_selected: n.is_selected,
                    value_sha256: n.value.as_deref().map(|v| uia::sha256_hex(v.as_bytes())),
                })
            })
            .collect();
        let ref_count = refs.len();
        let snap = UiSnapshot {
            version: SNAPSHOT_SCHEMA_VERSION,
            owner: SNAPSHOT_OWNER_TAG.to_string(),
            snapshot_id: snapshot_id.clone(),
            created_at_ms: now_ms,
            expires_at_ms,
            hwnd: result.window.hwnd,
            pid: result.window.pid,
            process_creation_time_100ns: live_proc_creation.unwrap_or(0),
            window_class: result.window.class_name.clone(),
            scope_root: result.stats.scoped_root.clone(),
            filtered: result.stats.filtered,
            complete: result.stats.complete,
            truncated: result.stats.truncated,
            timed_out: result.stats.timed_out,
            query_signature: Some(sig),
            refs,
        };

        let diff_outcome: Option<SnapshotDiffOutcome> = previous_snapshot_id.as_deref().map(|prev_sid| {
            match load_baseline_snapshot(
                &dir,
                prev_sid,
                now_ms,
                result.window.hwnd,
                result.window.pid,
                live_proc_creation,
                Some(result.window.class_name.as_str()),
            ) {
                Ok(prev_snap) => compute_snapshot_diff(&prev_snap, &snap),
                Err(e) => {
                    let reason = match e {
                        SnapshotResolveError::Expired(_) => "baseline_expired",
                        SnapshotResolveError::TargetMismatch(_) => "baseline_target_mismatch",
                        SnapshotResolveError::ProcessReused(_) => "baseline_process_reused",
                        SnapshotResolveError::InvalidId(_)
                        | SnapshotResolveError::NotFound(_)
                        | SnapshotResolveError::Malformed(_)
                        | SnapshotResolveError::RefNotFound(_) => "baseline_missing_or_invalid",
                    };
                    SnapshotDiffOutcome {
                        mode: "full",
                        fallback_reason: Some(reason),
                        unchanged_count: 0,
                        delta: None,
                    }
                }
            }
        });

        save_snapshot(&dir, &snap, now_ms)?;

        if let Some(diff) = diff_outcome {
            if diff.mode == "unchanged" {
                return Ok(json!({
                    "backend": backend_label,
                    "coordinate_space": "physical_pixels",
                    "format": format,
                    "snapshot_mode": "unchanged",
                    "snapshot_id": snapshot_id,
                    "previous_snapshot_id": previous_snapshot_id,
                    "snapshot_expires_at_ms": expires_at_ms,
                    "snapshot_ttl_ms": ref_ttl_ms,
                    "ref_count": ref_count,
                    "unchanged_count": diff.unchanged_count,
                    "window": result.window,
                    "stats": result.stats,
                }));
            }
            if diff.mode == "delta" {
                return Ok(json!({
                    "backend": backend_label,
                    "coordinate_space": "physical_pixels",
                    "format": format,
                    "snapshot_mode": "delta",
                    "snapshot_id": snapshot_id,
                    "previous_snapshot_id": previous_snapshot_id,
                    "snapshot_expires_at_ms": expires_at_ms,
                    "snapshot_ttl_ms": ref_ttl_ms,
                    "ref_count": ref_count,
                    "unchanged_count": diff.unchanged_count,
                    "delta": diff.delta,
                    "window": result.window,
                    "stats": result.stats,
                }));
            }
            let out = if format == "compact" {
                let nodes_text = uia::format_nodes_compact(&result.nodes);
                json!({
                    "backend": backend_label,
                    "coordinate_space": "physical_pixels",
                    "format": "compact",
                    "snapshot_mode": "full",
                    "fallback_reason": diff.fallback_reason,
                    "previous_snapshot_id": previous_snapshot_id,
                    "snapshot_id": snapshot_id,
                    "snapshot_expires_at_ms": expires_at_ms,
                    "snapshot_ttl_ms": ref_ttl_ms,
                    "ref_count": ref_count,
                    "window": result.window,
                    "stats": result.stats,
                    "nodes_text": nodes_text,
                })
            } else {
                json!({
                    "backend": backend_label,
                    "coordinate_space": "physical_pixels",
                    "snapshot_mode": "full",
                    "fallback_reason": diff.fallback_reason,
                    "previous_snapshot_id": previous_snapshot_id,
                    "snapshot_id": snapshot_id,
                    "snapshot_expires_at_ms": expires_at_ms,
                    "snapshot_ttl_ms": ref_ttl_ms,
                    "ref_count": ref_count,
                    "window": result.window,
                    "stats": result.stats,
                    "nodes": result.nodes,
                })
            };
            return Ok(out);
        }

        let out = if format == "compact" {
            let nodes_text = uia::format_nodes_compact(&result.nodes);
            json!({
                "backend": backend_label,
                "coordinate_space": "physical_pixels",
                "format": "compact",
                "snapshot_id": snapshot_id,
                "snapshot_expires_at_ms": expires_at_ms,
                "snapshot_ttl_ms": ref_ttl_ms,
                "ref_count": ref_count,
                "window": result.window,
                "stats": result.stats,
                "nodes_text": nodes_text,
            })
        } else {
            json!({
                "backend": backend_label,
                "coordinate_space": "physical_pixels",
                "snapshot_id": snapshot_id,
                "snapshot_expires_at_ms": expires_at_ms,
                "snapshot_ttl_ms": ref_ttl_ms,
                "ref_count": ref_count,
                "window": result.window,
                "stats": result.stats,
                "nodes": result.nodes,
            })
        };
        return Ok(out);
    }

    if format == "compact" {
        let nodes_text = uia::format_nodes_compact(&result.nodes);
        Ok(json!({
            "backend": backend_label,
            "coordinate_space": "physical_pixels",
            "format": "compact",
            "window": result.window,
            "stats": result.stats,
            "nodes_text": nodes_text,
        }))
    } else {
        Ok(json!({
            "backend": backend_label,
            "coordinate_space": "physical_pixels",
            "window": result.window,
            "stats": result.stats,
            "nodes": result.nodes,
        }))
    }
}

pub(crate) fn parse_selector_or_element_ref(
    backend: &dyn GuiBackend,
    args: &Value,
    hwnd: u64,
    expected_pid: u32,
    op_name: &str,
) -> Result<(uia::UiaControlSelector, Option<Value>), String> {
    let has_selector = args.get("selector").is_some_and(|v| !v.is_null());
    let has_ref = args.get("element_ref").is_some_and(|v| !v.is_null());
    if has_selector && has_ref {
        return Err(format!(
            "{op_name} accepts either 'selector' or 'element_ref', not both"
        ));
    }
    if !has_selector && !has_ref {
        return Err(format!(
            "{op_name} requires either a 'selector' object or an 'element_ref' object"
        ));
    }
    if let Some(ref_val) = args.get("element_ref").filter(|v| !v.is_null()) {
        let obj = ref_val
            .as_object()
            .ok_or_else(|| format!("{op_name} element_ref must be an object"))?;
        let snapshot_id = obj
            .get("snapshot_id")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{op_name} element_ref.snapshot_id must be a string"))?;
        let ref_id = obj
            .get("ref")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{op_name} element_ref.ref must be a string"))?;

        let windows = backend.list_windows()?;
        let live_win = windows
            .into_iter()
            .find(|w| w.hwnd == hwnd)
            .ok_or_else(|| format!("window hwnd {hwnd} not found"))?;
        if live_win.pid != expected_pid {
            return Err(format!(
                "window hwnd {hwnd} pid mismatch: expected {expected_pid}, actual {}",
                live_win.pid
            ));
        }
        let live_proc_creation = if backend.backend_kind() == "mock_synthetic" {
            None
        } else {
            smh_windows_uia_patterns::snapshots::query_process_creation_time_100ns(expected_pid)
        };
        let (_snap, rec) = smh_windows_uia_patterns::snapshots::load_and_resolve_ref(
            &smh_windows_uia_patterns::snapshots::default_snapshot_dir(),
            snapshot_id,
            ref_id,
            smh_windows_uia_patterns::snapshots::now_epoch_ms(),
            hwnd,
            expected_pid,
            live_proc_creation,
            Some(live_win.class_name.as_str()),
        )
        .map_err(|e| format!("{op_name} element_ref rejected: {e}"))?;

        let expected_bounds_px = if rec.runtime_id.as_deref().is_some_and(|r| !r.is_empty()) {
            None
        } else if rec.bounds_px[2] > 0 && rec.bounds_px[3] > 0 {
            Some(win32::RectPx {
                x: rec.bounds_px[0],
                y: rec.bounds_px[1],
                width: rec.bounds_px[2] as u32,
                height: rec.bounds_px[3] as u32,
            })
        } else {
            None
        };
        let selector = uia::UiaControlSelector {
            role: rec.role,
            name: rec.name,
            automation_id: rec.automation_id,
            expected_bounds_px,
            expected_runtime_id: rec.runtime_id,
        };
        selector.validate()?;
        let meta = json!({
            "snapshot_id": snapshot_id,
            "ref": rec.ref_id,
            "re_resolved_fresh": true,
        });
        return Ok((selector, Some(meta)));
    }

    let selector_val = args.get("selector").unwrap();
    let selector: uia::UiaControlSelector = serde_json::from_value(selector_val.clone())
        .map_err(|e| format!("invalid selector: {e}"))?;
    selector.validate()?;
    Ok((selector, None))
}

fn handle_verify_control_value(
    backend: &dyn GuiBackend,
    args: &Value,
) -> Result<Value, String> {
    let target_obj = args.get("target").and_then(Value::as_object);
    let hwnd = target_obj
        .and_then(|t| t.get("hwnd"))
        .or_else(|| args.get("hwnd"))
        .and_then(Value::as_u64)
        .filter(|&h| h > 0)
        .ok_or_else(|| {
            "verify_control_value requires positive integer hwnd (top-level or under target.hwnd)"
                .to_string()
        })?;
    let expected_pid = target_obj
        .and_then(|t| t.get("expected_pid"))
        .or_else(|| args.get("expected_pid"))
        .and_then(Value::as_u64)
        .and_then(|p| u32::try_from(p).ok())
        .filter(|&p| p > 0)
        .ok_or_else(|| {
            "verify_control_value requires positive 32-bit integer expected_pid (top-level or under target.expected_pid)"
                .to_string()
        })?;

    let scope_env = env::var("SMH_GUI_INPUT_SCOPE").ok();
    let allowed_hwnd_env = env::var("SMH_GUI_INPUT_ALLOWED_HWND").ok();
    let allowed_pid_env = env::var("SMH_GUI_INPUT_ALLOWED_PID").ok();
    let scope_pid = enforce_window_scope_with_env(
        hwnd,
        scope_env.as_deref(),
        allowed_hwnd_env.as_deref(),
        allowed_pid_env.as_deref(),
    )?;
    if let Some(sp) = scope_pid {
        if sp != expected_pid {
            return Err(format!(
                "expected_pid {expected_pid} does not match pinned single-window scope pid {sp}"
            ));
        }
    }

    let (selector, resolved_ref) = parse_selector_or_element_ref(
        backend,
        args,
        hwnd,
        expected_pid,
        "verify_control_value",
    )?;

    let expected_value: Option<String> = match args.get("expected_value") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let text = v
                .as_str()
                .ok_or_else(|| "expected_value must be a UTF-8 string".to_string())?;
            if text.len() > uia::MAX_VERIFY_VALUE_UTF8_BYTES {
                return Err(format!(
                    "expected_value ({} UTF-8 bytes) exceeds maximum allowed {} bytes (32 KiB)",
                    text.len(),
                    uia::MAX_VERIFY_VALUE_UTF8_BYTES
                ));
            }
            Some(text.to_string())
        }
    };

    let caller_sha256: Option<String> = match args.get("expected_sha256") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let raw = v
                .as_str()
                .ok_or_else(|| "expected_sha256 must be a 64-character hex string".to_string())?;
            Some(uia::normalize_expected_sha256(raw)?)
        }
    };

    let (expected_sha256, expected_utf8_bytes) = match (&expected_value, caller_sha256) {
        (Some(val), Some(sha)) => {
            let computed = uia::sha256_hex(val.as_bytes());
            if computed != sha {
                return Err(
                    "expected_value SHA-256 digest does not match caller-supplied expected_sha256"
                        .to_string(),
                );
            }
            (sha, Some(val.len()))
        }
        (Some(val), None) => (uia::sha256_hex(val.as_bytes()), Some(val.len())),
        (None, Some(sha)) => (sha, None),
        (None, None) => {
            return Err(
                "verify_control_value requires at least one of expected_value or expected_sha256"
                    .to_string(),
            );
        }
    };

    let timeout_ms = match args.get("timeout_ms") {
        None | Some(Value::Null) => uia::DEFAULT_TIMEOUT_MS,
        Some(v) => match v.as_u64() {
            Some(ms) if (uia::MIN_TIMEOUT_MS..=uia::HARD_TIMEOUT_MS).contains(&ms) => ms,
            _ => {
                return Err(format!(
                    "timeout_ms must be an integer between {} and {}",
                    uia::MIN_TIMEOUT_MS,
                    uia::HARD_TIMEOUT_MS
                ));
            }
        },
    };

    let req = uia::VerifyControlValueRequest {
        expected_pid,
        selector,
        expected_value,
        expected_sha256,
        expected_utf8_bytes,
        timeout_ms,
    };

    let res = backend.verify_control_value(hwnd, &req)?;
    let mut out = json!({
        "backend": backend.backend_kind(),
        "coordinate_space": "physical_pixels",
        "window": res.window,
        "element": res.element,
        "value_source": res.value_source,
        "exact_match": res.exact_match,
        "normalized_lf_match": res.normalized_lf_match,
        "truncated": res.truncated,
        "max_utf8_bytes": res.max_utf8_bytes,
        "actual_utf8_bytes": res.actual_utf8_bytes,
        "actual_utf8_bytes_lower_bound": res.actual_utf8_bytes_lower_bound,
        "actual_utf16_units": res.actual_utf16_units,
        "expected_utf8_bytes": res.expected_utf8_bytes,
        "actual_sha256": res.actual_sha256,
        "expected_sha256": res.expected_sha256,
        "pattern_status": res.pattern_status,
        "diagnostics": res.diagnostics,
        "elapsed_ms": res.elapsed_ms,
    });
    if let Some(rr) = resolved_ref {
        if let Some(obj) = out.as_object_mut() {
            obj.insert("resolved_ref".to_string(), rr);
        }
    }
    Ok(out)
}

fn handle_inspect_control_state(
    backend: &dyn GuiBackend,
    args: &Value,
) -> Result<Value, String> {
    let target_obj = args.get("target").and_then(Value::as_object);
    let hwnd = args
        .get("hwnd")
        .or_else(|| target_obj.and_then(|t| t.get("hwnd")))
        .and_then(Value::as_u64)
        .filter(|&v| v > 0)
        .ok_or_else(|| {
            "inspect_control_state requires positive integer hwnd (top-level or under target.hwnd)"
                .to_string()
        })?;
    let expected_pid = args
        .get("expected_pid")
        .or_else(|| target_obj.and_then(|t| t.get("expected_pid")))
        .and_then(Value::as_u64)
        .filter(|&v| v > 0 && v <= u32::MAX as u64)
        .map(|v| v as u32)
        .ok_or_else(|| {
            "inspect_control_state requires positive 32-bit integer expected_pid (top-level or under target.expected_pid)"
                .to_string()
        })?;

    let scope_env = env::var("SMH_GUI_INPUT_SCOPE").ok();
    let allowed_hwnd_env = env::var("SMH_GUI_INPUT_ALLOWED_HWND").ok();
    let allowed_pid_env = env::var("SMH_GUI_INPUT_ALLOWED_PID").ok();
    let scope_pid = enforce_window_scope_with_env(
        hwnd,
        scope_env.as_deref(),
        allowed_hwnd_env.as_deref(),
        allowed_pid_env.as_deref(),
    )?;
    if let Some(sp) = scope_pid {
        if sp != expected_pid {
            return Err(format!(
                "expected_pid {expected_pid} is outside single_window scope (allowed pid {sp})"
            ));
        }
    }

    let (selector, resolved_ref) = parse_selector_or_element_ref(
        backend,
        args,
        hwnd,
        expected_pid,
        "inspect_control_state",
    )?;

    let timeout_ms = match args.get("timeout_ms") {
        None | Some(Value::Null) => uia::DEFAULT_TIMEOUT_MS,
        Some(v) => {
            let ms = v.as_u64().ok_or("timeout_ms must be integer")?;
            if !(uia::MIN_TIMEOUT_MS..=uia::HARD_TIMEOUT_MS).contains(&ms) {
                return Err(format!(
                    "timeout_ms must be within {}..={}",
                    uia::MIN_TIMEOUT_MS,
                    uia::HARD_TIMEOUT_MS
                ));
            }
            ms
        }
    };

    let req = uia::InspectControlStateRequest {
        expected_pid,
        selector,
        timeout_ms,
    };
    let res = backend.inspect_control_state(hwnd, &req)?;
    let mut out = json!({
        "backend": backend.backend_kind(),
        "coordinate_space": "physical_pixels",
        "window": res.window,
        "element": res.element,
        "patterns": res.patterns,
        "diagnostics": res.diagnostics,
        "elapsed_ms": res.elapsed_ms,
    });
    if let Some(rr) = resolved_ref {
        if let Some(obj) = out.as_object_mut() {
            obj.insert("resolved_ref".to_string(), rr);
        }
    }
    Ok(out)
}

fn main() {
    let mut line = String::new();
    if io::stdin().lock().read_line(&mut line).is_err() || line.trim().is_empty() {
        let _ = writeln!(
            io::stdout(),
            "{}",
            json!({ "ok": false, "error": "empty plugin request" })
        );
        return;
    }
    let req: Value = match serde_json::from_str(line.trim()) {
        Ok(v) => v,
        Err(e) => {
            let _ = writeln!(
                io::stdout(),
                "{}",
                json!({ "ok": false, "error": format!("invalid request JSON: {e}") })
            );
            return;
        }
    };
    let op = req.get("op").and_then(Value::as_str).unwrap_or("");
    let args = req.get("args").cloned().unwrap_or_else(|| json!({}));
    let stage_dir = env::var_os("SMH_ARTIFACT_STAGING_DIR").map(std::path::PathBuf::from);
    let use_mock = env::var("SMH_WINDOWS_GUI_MOCK").as_deref() == Ok("1");
    let backend: Box<dyn GuiBackend> = if use_mock {
        Box::new(mock::MockGuiBackend)
    } else {
        Box::new(win32::RealWindowsBackend)
    };
    let t_plugin = std::time::Instant::now();
    let request_id = env::var("SMH_REQUEST_ID").ok().filter(|s| !s.trim().is_empty());
    let resp = match handle_op(backend.as_ref(), op, &args, stage_dir.as_deref()) {
        Ok(mut result) => {
            if let Some(obj) = result.as_object_mut() {
                obj.insert("plugin_total_ms".to_string(), json!(t_plugin.elapsed().as_millis() as u64));
                if let Some(ref rid) = request_id {
                    obj.insert("request_id".to_string(), json!(rid));
                }
            }
            json!({ "ok": true, "result": result })
        }
        Err(error) => json!({ "ok": false, "error": error }),
    };
    let _ = writeln!(io::stdout(), "{resp}");
    let _ = io::stdout().flush();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_stage_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = env::temp_dir().join(format!("smh-gui-test-{tag}-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn mock_lists_displays_and_windows_with_physical_geometry_and_dpi() {
        let backend = mock::MockGuiBackend;
        let d = handle_op(&backend, "list_displays", &json!({}), None).unwrap();
        assert_eq!(d["coordinate_space"], "physical_pixels");
        let displays = d["displays"].as_array().unwrap();
        assert_eq!(displays.len(), 2);
        assert_eq!(displays[0]["id"], "DISPLAY1");
        assert_eq!(displays[0]["is_primary"], true);
        assert_eq!(displays[1]["dpi_x"], 144);
        assert_eq!(displays[1]["scale_factor"], 1.5);

        let w = handle_op(&backend, "list_windows", &json!({}), None).unwrap();
        let windows = w["windows"].as_array().unwrap();
        assert!(windows.len() >= 3);
        assert_eq!(windows[0]["hwnd"], 1001);
        assert_eq!(windows[1]["scale_factor"], 1.5);
    }

    #[test]
    fn mock_captures_display_and_window_as_png_and_jpeg_and_enforces_bounds() {
        let backend = mock::MockGuiBackend;
        let stage = temp_stage_dir("cap");

        // Display PNG capture with downscale
        let res_png = handle_op(
            &backend,
            "capture_screen",
            &json!({
                "target_type": "display",
                "display_id": "DISPLAY1",
                "format": "png",
                "max_width": 160
            }),
            Some(&stage),
        )
        .unwrap();
        assert_eq!(res_png["capture_width_px"], 160);
        assert_eq!(res_png["smh_artifact_stage"]["mime_type"], "image/png");
        let png_bytes = fs::read(stage.join("capture.png")).unwrap();
        assert!(png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));

        // Window JPEG capture
        let res_jpg = handle_op(
            &backend,
            "capture_screen",
            &json!({
                "target_type": "window",
                "hwnd": 1002,
                "format": "jpeg",
                "quality": 75
            }),
            Some(&stage),
        )
        .unwrap();
        assert_eq!(res_jpg["dpi_x"], 144);
        assert_eq!(res_jpg["smh_artifact_stage"]["mime_type"], "image/jpeg");
        let jpg_bytes = fs::read(stage.join("capture.jpg")).unwrap();
        assert!(jpg_bytes.starts_with(&[0xFF, 0xD8, 0xFF]));

        // Oversized rejection when max_bytes is exceeded
        let err_big = handle_op(
            &backend,
            "capture_screen",
            &json!({
                "target_type": "window",
                "hwnd": 1004,
                "format": "png",
                "max_bytes": 1024
            }),
            Some(&stage),
        )
        .unwrap_err();
        assert!(err_big.contains("exceeds max_bytes"));

        // Invalid target, minimized window, and unsupported format
        assert!(handle_op(&backend, "capture_screen", &json!({}), Some(&stage)).is_err());
        assert!(handle_op(
            &backend,
            "capture_screen",
            &json!({"target_type": "display", "display_id": "NOPE"}),
            Some(&stage),
        )
        .is_err());
        assert!(handle_op(
            &backend,
            "capture_screen",
            &json!({"target_type": "window", "hwnd": 1003}),
            Some(&stage),
        )
        .unwrap_err()
        .contains("minimized"));
        assert!(handle_op(
            &backend,
            "capture_screen",
            &json!({"target_type": "display", "display_id": "DISPLAY1", "format": "bmp"}),
            Some(&stage),
        )
        .is_err());

        let _ = fs::remove_dir_all(&stage);
    }

    #[test]
    fn fail_closed_window_capture_and_checked_pixel_bounds() {
        use crate::win32::{validate_capture_bounds, RectPx, MAX_CAPTURE_DIM_PX};

        // Valid 8K (7680x4320) fits within pixel/byte limits.
        let (px, bgra, rgb) = validate_capture_bounds(&RectPx {
            x: 0,
            y: 0,
            width: 7680,
            height: 4320,
        })
        .unwrap();
        assert_eq!(px, 7680 * 4320);
        assert_eq!(bgra, px * 4);
        assert_eq!(rgb, px * 3);

        // Zero, per-axis > MAX_CAPTURE_DIM_PX, and > MAX_CAPTURE_PIXELS all fail closed.
        assert!(validate_capture_bounds(&RectPx {
            x: 0,
            y: 0,
            width: 0,
            height: 100
        })
        .is_err());
        assert!(validate_capture_bounds(&RectPx {
            x: 0,
            y: 0,
            width: MAX_CAPTURE_DIM_PX + 1,
            height: 100
        })
        .unwrap_err()
        .contains("exceed maximum allowed"));
        assert!(validate_capture_bounds(&RectPx {
            x: 0,
            y: 0,
            width: 8192,
            height: 8192
        })
        .unwrap_err()
        .contains("pixel count"));

        let backend = mock::MockGuiBackend;
        let stage = temp_stage_dir("fail_closed");

        // Protected window (hwnd 1005): PrintWindow failure MUST fail closed with no desktop fallback
        // and write no staged capture file.
        let err_pw = handle_op(
            &backend,
            "capture_screen",
            &json!({"target_type": "window", "hwnd": 1005, "format": "png"}),
            Some(&stage),
        )
        .unwrap_err();
        assert!(err_pw.contains("PrintWindow"));
        assert!(err_pw.contains("fallback is disabled"));
        assert!(!stage.join("capture.png").exists());

        // Hidden window (hwnd 1006): rejected cleanly.
        let err_hid = handle_op(
            &backend,
            "capture_screen",
            &json!({"target_type": "window", "hwnd": 1006, "format": "png"}),
            Some(&stage),
        )
        .unwrap_err();
        assert!(err_hid.contains("hidden"));

        // Extreme dimensions window (hwnd 1007, 10000x5000): rejected BEFORE pixel allocation.
        let err_huge = handle_op(
            &backend,
            "capture_screen",
            &json!({"target_type": "window", "hwnd": 1007, "format": "png"}),
            Some(&stage),
        )
        .unwrap_err();
        assert!(err_huge.contains("exceed maximum allowed"));

        let _ = fs::remove_dir_all(&stage);
    }

    #[test]
    fn mock_captures_virtual_desktop_including_negative_origins() {
        use crate::codec::RawRgbImage;
        use crate::win32::{CapturedFrame, DisplayInfo, RectPx, WindowInfo};

        let backend = mock::MockGuiBackend;
        let stage = temp_stage_dir("desktop");
        let res = handle_op(
            &backend,
            "capture_screen",
            &json!({
                "target_type": "desktop",
                "format": "png",
                "max_width": 240
            }),
            Some(&stage),
        )
        .unwrap();
        assert_eq!(res["target_type"], "desktop");
        assert_eq!(res["target_bounds_px"]["x"], 0);
        assert_eq!(res["target_bounds_px"]["y"], 0);
        assert_eq!(res["target_bounds_px"]["width"], 4480);
        assert_eq!(res["target_bounds_px"]["height"], 1440);
        assert_eq!(res["capture_width_px"], 240);
        assert!(stage.join("capture.png").exists());
        let _ = fs::remove_dir_all(&stage);

        struct NegativeOriginBackend;
        impl GuiBackend for NegativeOriginBackend {
            fn backend_kind(&self) -> &'static str {
                "mock_negative_origin"
            }
            fn list_displays(&self) -> Result<Vec<DisplayInfo>, String> {
                Ok(vec![
                    DisplayInfo {
                        id: "DISPLAY_LEFT".into(),
                        name: r"\\.\DISPLAY_LEFT".into(),
                        is_primary: false,
                        bounds_px: RectPx {
                            x: -1920,
                            y: -200,
                            width: 1920,
                            height: 1080,
                        },
                        dpi_x: 120,
                        dpi_y: 120,
                        scale_factor: 1.25,
                    },
                    DisplayInfo {
                        id: "DISPLAY_MAIN".into(),
                        name: r"\\.\DISPLAY_MAIN".into(),
                        is_primary: true,
                        bounds_px: RectPx {
                            x: 0,
                            y: 0,
                            width: 1920,
                            height: 1080,
                        },
                        dpi_x: 96,
                        dpi_y: 96,
                        scale_factor: 1.0,
                    },
                ])
            }
            fn list_windows(&self) -> Result<Vec<WindowInfo>, String> {
                Ok(vec![])
            }
            fn capture_display(&self, display_id: &str) -> Result<CapturedFrame, String> {
                let d = self
                    .list_displays()?
                    .into_iter()
                    .find(|d| d.id == display_id)
                    .ok_or_else(|| format!("unknown display_id: {display_id}"))?;
                Ok(CapturedFrame {
                    image: RawRgbImage {
                        width: 64,
                        height: 36,
                        rgb: vec![128; 64 * 36 * 3],
                    },
                    target_bounds_px: d.bounds_px,
                    dpi_x: d.dpi_x,
                    dpi_y: d.dpi_y,
                    scale_factor: d.scale_factor,
                    display_id: Some(d.id),
                    hwnd: None,
                    window_geometry: None,
                })
            }
            fn capture_desktop(&self) -> Result<CapturedFrame, String> {
                Ok(CapturedFrame {
                    image: RawRgbImage {
                        width: 128,
                        height: 44,
                        rgb: vec![64; 128 * 44 * 3],
                    },
                    target_bounds_px: RectPx {
                        x: -1920,
                        y: -200,
                        width: 3840,
                        height: 1280,
                    },
                    dpi_x: 96,
                    dpi_y: 96,
                    scale_factor: 1.0,
                    display_id: None,
                    hwnd: None,
                    window_geometry: None,
                })
            }
            fn capture_window(&self, _hwnd: u64) -> Result<CapturedFrame, String> {
                Err("unused".into())
            }
            fn inspect_window_text(
                &self,
                _hwnd: u64,
                _opts: &crate::uia::InspectWindowOptions,
            ) -> Result<crate::uia::WindowTextInspection, String> {
                Err("unused".into())
            }
            fn verify_control_value(
                &self,
                _hwnd: u64,
                _req: &crate::uia::VerifyControlValueRequest,
            ) -> Result<crate::uia::ControlValueVerification, String> {
                Err("unused".into())
            }
            fn inspect_control_state(
                &self,
                _hwnd: u64,
                _req: &crate::uia::InspectControlStateRequest,
            ) -> Result<crate::uia::ControlStateInspection, String> {
                Err("unused".into())
            }
        }

        let neg_stage = temp_stage_dir("neg_desktop");
        let neg_res = handle_op(
            &NegativeOriginBackend,
            "capture_screen",
            &json!({"target_type": "desktop", "format": "png"}),
            Some(&neg_stage),
        )
        .unwrap();
        assert_eq!(neg_res["target_bounds_px"]["x"], -1920);
        assert_eq!(neg_res["target_bounds_px"]["y"], -200);
        assert_eq!(neg_res["target_bounds_px"]["width"], 3840);
        assert_eq!(neg_res["target_bounds_px"]["height"], 1280);
        let _ = fs::remove_dir_all(&neg_stage);
    }

    #[test]
    fn mock_inspect_window_text_redacts_passwords_and_enforces_bounds_and_pid() {
        let backend = mock::MockGuiBackend;

        // Default inspection: returns visible non-password nodes, redacts both IsPassword and password-named Edit, omits offscreen.
        let res = handle_op(
            &backend,
            "inspect_window_text",
            &json!({"hwnd": 1001, "expected_pid": 4242}),
            None,
        )
        .unwrap();
        assert_eq!(res["window"]["hwnd"], 1001);
        assert_eq!(res["window"]["pid"], 4242);
        assert_eq!(res["stats"]["redacted_password_nodes"], 2);
        assert_eq!(res["stats"]["returned_nodes"], 7);
        assert_eq!(res["stats"]["truncated"], false);
        let serialized = res.to_string();
        assert!(!serialized.contains("top-secret-password-123"));
        assert!(!serialized.contains("another-secret-456"));
        assert!(!serialized.contains("Offscreen scrolled item"));
        assert!(serialized.contains("Draft message body"));

        // Mismatched expected_pid fails closed.
        let err_pid = handle_op(
            &backend,
            "inspect_window_text",
            &json!({"hwnd": 1001, "expected_pid": 9999}),
            None,
        )
        .unwrap_err();
        assert!(err_pid.contains("pid mismatch"));

        // Hidden and minimized windows fail closed.
        assert!(handle_op(&backend, "inspect_window_text", &json!({"hwnd": 1003}), None)
            .unwrap_err()
            .contains("minimized"));
        assert!(handle_op(&backend, "inspect_window_text", &json!({"hwnd": 1006}), None)
            .unwrap_err()
            .contains("hidden"));

        // Tight max_nodes & max_text_chars enforce truncation.
        let bounded = handle_op(
            &backend,
            "inspect_window_text",
            &json!({"hwnd": 1001, "max_nodes": 2, "max_text_chars": 10}),
            None,
        )
        .unwrap();
        assert_eq!(bounded["stats"]["returned_nodes"], 2);
        assert_eq!(bounded["stats"]["truncated"], true);
        assert!(bounded["nodes"][0]["name"].as_str().unwrap().chars().count() <= 10);

        // Out-of-range bounds are rejected.
        assert!(handle_op(&backend, "inspect_window_text", &json!({"hwnd": 1001, "max_nodes": 501}), None).is_err());
        assert!(handle_op(&backend, "inspect_window_text", &json!({"hwnd": 1001, "timeout_ms": 50}), None).is_err());
        assert!(handle_op(&backend, "inspect_window_text", &json!({"hwnd": 1001, "format": "xml"}), None).is_err());

        // Opt-in compact format preserves window identity, stats, bounds, state, composer text,
        // and password redaction while reducing serialized payload size.
        let compact = handle_op(
            &backend,
            "inspect_window_text",
            &json!({"hwnd": 1001, "expected_pid": 4242, "format": "compact"}),
            None,
        )
        .unwrap();
        assert_eq!(compact["format"], "compact");
        assert_eq!(compact["window"]["hwnd"], 1001);
        assert_eq!(compact["stats"]["redacted_password_nodes"], 2);
        assert_eq!(compact["stats"]["returned_nodes"], 7);
        assert!(compact.get("nodes").is_none());
        let text = compact["nodes_text"].as_str().unwrap();
        assert!(text.contains("Document [110,130,280,140] \"Synthetic Conversation\""));
        assert!(text.contains("Edit [116,280,220,32] focused \"Composer\" val=\"Draft message body\""));
        assert!(text.contains("Button [344,280,48,32] \"Send\""));
        assert!(!text.contains("top-secret-password-123"));
        assert!(!text.contains("another-secret-456"));
        assert!(compact.to_string().len() < res.to_string().len());
    }

    #[test]
    fn inspect_window_scope_enforcement_blocks_non_pinned_window() {
        assert_eq!(
            enforce_window_scope_with_env(1001, Some("desktop"), None, None).unwrap(),
            None
        );
        assert_eq!(
            enforce_window_scope_with_env(1001, Some("window"), Some("1001"), Some("4242")).unwrap(),
            Some(4242)
        );
        assert!(
            enforce_window_scope_with_env(1002, Some("window"), Some("1001"), Some("4242"))
                .unwrap_err()
                .contains("outside pinned single-window scope")
        );
        assert!(
            enforce_window_scope_with_env(1001, Some("single_window"), None, None)
                .unwrap_err()
                .contains("SMH_GUI_INPUT_ALLOWED_HWND")
        );
    }
    #[test]
    fn capture_screen_crop_rect_supports_negative_origins_mixed_dpi_and_fails_closed_out_of_bounds() {
        let dir = temp_stage_dir("crop");
        let backend = mock::MockGuiBackend;

        // 1a. Negative monitor origin translation (-1920, -200) -> checked relative (120, 100).
        let neg_target = win32::RectPx { x: -1920, y: -200, width: 6400, height: 1640 };
        let neg_crop = win32::RectPx { x: -1800, y: -100, width: 400, height: 200 };
        let (rx, ry, cw, ch) = translate_crop_rect_to_target(&neg_crop, &neg_target, 6400, 1640).unwrap();
        assert_eq!((rx, ry, cw, ch), (120, 100, 400, 200));

        // 1b. Desktop capture crop-before-resize with exact coordinate mapping.
        // MockGuiBackend desktop buffer is 480x180; crop 200x100 at (40, 20) and downscale to max_width 100.
        let res_desk = handle_op(
            &backend,
            "capture_screen",
            &json!({
                "target_type": "desktop",
                "format": "jpeg",
                "quality": 75,
                "crop_rect_px": { "x": 40, "y": 20, "width": 200, "height": 100 },
                "max_width": 100
            }),
            Some(&dir),
        )
        .unwrap();
        assert_eq!(res_desk["crop_rect_px"]["x"], 40);
        assert_eq!(res_desk["crop_rect_px"]["y"], 20);
        assert_eq!(res_desk["encoded_width_px"], 100);
        assert_eq!(res_desk["encoded_height_px"], 50);
        assert_eq!(res_desk["coordinate_mapping"]["origin_screen_px"]["x"], 40);
        assert_eq!(res_desk["coordinate_mapping"]["origin_screen_px"]["y"], 20);
        assert_eq!(res_desk["coordinate_mapping"]["scale_x"], 2.0);
        assert_eq!(res_desk["coordinate_mapping"]["scale_y"], 2.0);

        // 2. Window capture on mixed-DPI window (hwnd 1002: x=2000, y=100, 480x320, scale 1.5).
        let res_win = handle_op(
            &backend,
            "capture_screen",
            &json!({
                "target_type": "window",
                "hwnd": 1002,
                "format": "jpeg",
                "quality": 80,
                "crop_rect_px": { "x": 2040, "y": 150, "width": 200, "height": 100 }
            }),
            Some(&dir),
        )
        .unwrap();
        assert_eq!(res_win["source_width_px"], 480);
        assert_eq!(res_win["source_height_px"], 320);
        assert_eq!(res_win["encoded_width_px"], 200);
        assert_eq!(res_win["encoded_height_px"], 100);
        assert_eq!(res_win["coordinate_mapping"]["origin_screen_px"]["x"], 2040);
        assert_eq!(res_win["coordinate_mapping"]["origin_screen_px"]["y"], 150);

        // 3. Out-of-target crop fails closed (no silent clamping).
        let oob = handle_op(
            &backend,
            "capture_screen",
            &json!({
                "target_type": "window",
                "hwnd": 1002,
                "format": "jpeg",
                "crop_rect_px": { "x": 1990, "y": 150, "width": 200, "height": 100 }
            }),
            Some(&dir),
        )
        .unwrap_err();
        assert!(oob.contains("outside target bounds"), "err={oob}");

        // 4. Zero-width crop fails closed.
        let zero = handle_op(
            &backend,
            "capture_screen",
            &json!({
                "target_type": "window",
                "hwnd": 1002,
                "format": "jpeg",
                "crop_rect_px": { "x": 2040, "y": 150, "width": 0, "height": 100 }
            }),
            Some(&dir),
        )
        .unwrap_err();
        assert!(zero.contains("positive"), "err={zero}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn crop_reduces_jpeg_payload_and_chunk_count_on_synthetic_frame() {
        let w: u32 = 1920;
        let h: u32 = 1080;
        let mut rgb = vec![0u8; (w as usize) * (h as usize) * 3];
        for y in 0..h {
            for x in 0..w {
                let idx = ((y as usize) * (w as usize) + (x as usize)) * 3;
                let checker = ((x / 16) ^ (y / 16)) & 1;
                let fine = ((x * 7 + y * 13) & 0xFF) as u8;
                rgb[idx] = if checker == 0 { fine } else { 255 - fine };
                rgb[idx + 1] = ((x.wrapping_mul(3) ^ y.wrapping_mul(5)) & 0xFF) as u8;
                rgb[idx + 2] = (((x + y) / 2) & 0xFF) as u8;
            }
        }
        let full = codec::RawRgbImage { width: w, height: h, rgb };

        let t0 = std::time::Instant::now();
        let full_jpeg = codec::encode_jpeg(&full, 80).unwrap();
        let full_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let t1 = std::time::Instant::now();
        let cropped = full.crop(660, 820, 600, 200).unwrap();
        let crop_jpeg = codec::encode_jpeg(&cropped, 80).unwrap();
        let crop_ms = t1.elapsed().as_secs_f64() * 1000.0;

        let full_chunks = full_jpeg.len().div_ceil(32768);
        let crop_chunks = crop_jpeg.len().div_ceil(32768);
        println!(
            "SYNTHETIC_CROP_BENCH full_1920x1080_bytes={} full_chunks_32k={} full_encode_ms={:.2} crop_600x200_bytes={} crop_chunks_32k={} crop_encode_ms={:.2}",
            full_jpeg.len(),
            full_chunks,
            full_ms,
            crop_jpeg.len(),
            crop_chunks,
            crop_ms,
        );
        assert!(crop_jpeg.len() < full_jpeg.len());
        assert!(crop_chunks < full_chunks);
    }

    #[test]
    fn verify_control_value_unicode_multiline_long_and_sha256() {
        let backend = mock::MockGuiBackend;
        let long_draft = mock::mock_long_unicode_draft();
        assert!(long_draft.chars().count() > 1_000);
        let expected_sha = uia::sha256_hex(long_draft.as_bytes());

        // 1. Exact match via expected_value (> 1,000 chars, Unicode, multiline), zero raw text leaked.
        let res = handle_op(
            &backend,
            "verify_control_value",
            &json!({
                "target": { "hwnd": 1001, "expected_pid": 4242 },
                "selector": { "role": "Edit", "name": "LongComposer", "automation_id": "long-composer" },
                "expected_value": long_draft
            }),
            None,
        )
        .expect("long unicode verify should succeed");
        assert_eq!(res["exact_match"], true);
        assert_eq!(res["normalized_lf_match"], true);
        assert_eq!(res["truncated"], false);
        assert_eq!(res["value_source"], "text_pattern");
        assert_eq!(res["actual_utf8_bytes"], long_draft.len());
        assert_eq!(res["actual_sha256"], expected_sha);
        assert!(res.get("actual_value").is_none());
        assert!(res.get("expected_value").is_none());
        let serialized = res.to_string();
        assert!(!serialized.contains("Caf?"), "raw text must not appear in response");

        // 2. Digest-only match via expected_sha256 (uppercase normalized).
        let res_sha = handle_op(
            &backend,
            "verify_control_value",
            &json!({
                "hwnd": 1001,
                "expected_pid": 4242,
                "selector": { "role": "Edit", "automation_id": "long-composer" },
                "expected_sha256": expected_sha.to_uppercase()
            }),
            None,
        )
        .expect("digest-only verify should succeed");
        assert_eq!(res_sha["exact_match"], true);
        assert!(res_sha["normalized_lf_match"].is_null());

        // 3. Wrong value mismatch.
        let res_wrong = handle_op(
            &backend,
            "verify_control_value",
            &json!({
                "hwnd": 1001,
                "expected_pid": 4242,
                "selector": { "role": "Edit", "name": "Composer" },
                "expected_value": "Different draft"
            }),
            None,
        )
        .expect("wrong value returns non-matching verification");
        assert_eq!(res_wrong["exact_match"], false);
        assert_eq!(res_wrong["normalized_lf_match"], false);
        assert_eq!(res_wrong["truncated"], false);
    }

    #[test]
    fn verify_control_value_truncated_never_matches_and_enforces_limits() {
        let backend = mock::MockGuiBackend;
        // 1. Oversized (>32 KiB) actual control value must report truncated=true and exact_match=false.
        let prefix_32k = "A".repeat(uia::MAX_VERIFY_VALUE_UTF8_BYTES);
        let res = handle_op(
            &backend,
            "verify_control_value",
            &json!({
                "hwnd": 1001,
                "expected_pid": 4242,
                "selector": { "role": "Edit", "automation_id": "oversized-composer" },
                "expected_value": prefix_32k
            }),
            None,
        )
        .expect("oversized control returns truncated non-match");
        assert_eq!(res["truncated"], true);
        assert_eq!(res["exact_match"], false);
        assert_eq!(res["normalized_lf_match"], false);
        assert!(res["actual_sha256"].is_null());
        assert!(res["actual_utf8_bytes"].as_u64().unwrap() > uia::MAX_VERIFY_VALUE_UTF8_BYTES as u64);

        // 2. Direct helper check: source_truncated=true NEVER matches even if prefix bytes equal expected.
        let exp = "identical-prefix";
        let sha = uia::sha256_hex(exp.as_bytes());
        let cmp = uia::evaluate_control_value_match(exp, true, Some(exp), &sha);
        assert!(cmp.truncated);
        assert!(!cmp.exact_match);
        assert_eq!(cmp.normalized_lf_match, Some(false));
        assert!(cmp.actual_sha256.is_none());

        // 3. CRLF vs LF comparison: exact_match=false, normalized_lf_match=true.
        let crlf_cmp = uia::evaluate_control_value_match(
            "line1\r\nline2",
            false,
            Some("line1\nline2"),
            &uia::sha256_hex(b"line1\nline2"),
        );
        assert!(!crlf_cmp.truncated);
        assert!(!crlf_cmp.exact_match);
        assert_eq!(crlf_cmp.normalized_lf_match, Some(true));

        // 4. Caller expected_value > 32 KiB rejected.
        let too_big = "B".repeat(uia::MAX_VERIFY_VALUE_UTF8_BYTES + 1);
        let err = handle_op(
            &backend,
            "verify_control_value",
            &json!({
                "hwnd": 1001,
                "expected_pid": 4242,
                "selector": { "role": "Edit", "name": "Composer" },
                "expected_value": too_big
            }),
            None,
        )
        .unwrap_err();
        assert!(err.contains("32 KiB"));
    }

    #[test]
    fn verify_control_value_fails_closed_on_password_offscreen_ambiguous_and_pid_mismatch() {
        let backend = mock::MockGuiBackend;
        for (selector, expected_err) in [
            (json!({"role": "Edit", "name": "Secret Token"}), "no matching visible non-password"),
            (json!({"role": "Edit", "name": "Account Password"}), "no matching visible non-password"),
            (json!({"role": "Edit", "name": "OffscreenComposer"}), "no matching visible non-password"),
            (json!({"role": "Edit", "name": "DuplicateEdit"}), "matched 2 controls"),
        ] {
            let err = handle_op(
                &backend,
                "verify_control_value",
                &json!({
                    "hwnd": 1001,
                    "expected_pid": 4242,
                    "selector": selector,
                    "expected_value": "anything"
                }),
                None,
            )
            .unwrap_err();
            assert!(err.contains(expected_err), "unexpected error: {err}");
            assert!(!err.contains("top-secret-password-123"));
            assert!(!err.contains("another-secret-456"));
        }

        // PID mismatch fails closed.
        let err = handle_op(
            &backend,
            "verify_control_value",
            &json!({
                "hwnd": 1001,
                "expected_pid": 9999,
                "selector": { "role": "Edit", "name": "Composer" },
                "expected_value": "Draft message body"
            }),
            None,
        )
        .unwrap_err();
        assert!(err.contains("pid mismatch"));
    }

    #[test]
    fn capture_screen_supports_jpeg_420_444_timings_and_chunk_metadata() {
        let backend = mock::MockGuiBackend;
        let stage = temp_stage_dir("jpeg_subsampling");

        let j420 = handle_op(
            &backend,
            "capture_screen",
            &json!({ "target_type": "window", "hwnd": 1001, "format": "jpeg", "quality": 80 }),
            Some(&stage),
        )
        .unwrap();
        assert_eq!(j420["jpeg_subsampling"], "420");
        assert_eq!(j420["artifact_chunk_bytes"], ARTIFACT_CHUNK_RAW_BYTES);
        assert!(j420["estimated_artifact_chunks"].as_u64().unwrap() >= 1);
        assert!(j420["timings_ms"]["total_ms"].is_u64());
        assert!(j420["timings_ms"]["encode_ms"].is_u64());

        let j444 = handle_op(
            &backend,
            "capture_screen",
            &json!({
                "target_type": "window",
                "hwnd": 1001,
                "format": "jpeg",
                "quality": 80,
                "jpeg_subsampling": "444"
            }),
            Some(&stage),
        )
        .unwrap();
        assert_eq!(j444["jpeg_subsampling"], "444");
        assert!(j444["encoded_bytes"].as_u64().unwrap() > 0);

        let png_err = handle_op(
            &backend,
            "capture_screen",
            &json!({
                "target_type": "window",
                "hwnd": 1001,
                "format": "png",
                "jpeg_subsampling": "444"
            }),
            Some(&stage),
        )
        .unwrap_err();
        assert!(png_err.contains("only supported when format is 'jpeg'"));
    }

    #[test]
    fn inspect_control_state_and_optional_tree_states() {
        let backend = mock::MockGuiBackend;
        
        // Default inspect_window_text omits toggle_state / is_selected (no full-tree overhead by default).
        let tree_default = handle_op(
            &backend,
            "inspect_window_text",
            &json!({ "hwnd": 1001, "expected_pid": 4242, "format": "compact" }),
            None,
        )
        .unwrap();
        let txt_def = tree_default["nodes_text"].as_str().unwrap();
        assert!(!txt_def.contains("toggle="), "default should omit toggle state: {txt_def}");
        assert!(!txt_def.contains("selected="), "default should omit selection state: {txt_def}");

        // Opt-in include_control_states: true exposes bounded toggle/selection states.
        let tree_states = handle_op(
            &backend,
            "inspect_window_text",
            &json!({ "hwnd": 1001, "expected_pid": 4242, "format": "compact", "include_control_states": true }),
            None,
        )
        .unwrap();
        let txt_st = tree_states["nodes_text"].as_str().unwrap();
        assert!(txt_st.contains("toggle=indeterminate"), "txt={txt_st}");
        assert!(txt_st.contains("selected=false"), "txt={txt_st}");
        assert!(txt_st.contains("selected=true"), "txt={txt_st}");

        // Exact inspect_control_state on tri-state CheckBox.
        let chk = handle_op(
            &backend,
            "inspect_control_state",
            &json!({
                "target": { "hwnd": 1001, "expected_pid": 4242 },
                "selector": { "role": "CheckBox", "name": "Enable Sync" }
            }),
            None,
        )
        .unwrap();
        assert_eq!(chk["patterns"]["toggle"]["supported"], true);
        assert_eq!(chk["patterns"]["toggle"]["state"], "indeterminate");
        assert_eq!(chk["patterns"]["selection_item"]["supported"], false);

        // Exact inspect_control_state on SelectionItem RadioButton.
        let rad = handle_op(
            &backend,
            "inspect_control_state",
            &json!({
                "target": { "hwnd": 1001, "expected_pid": 4242 },
                "selector": { "role": "RadioButton", "name": "Option B" }
            }),
            None,
        )
        .unwrap();
        assert_eq!(rad["patterns"]["selection_item"]["supported"], true);
        assert_eq!(rad["patterns"]["selection_item"]["is_selected"], true);
        assert_eq!(rad["patterns"]["toggle"]["supported"], false);

        // Unsupported control (Edit) reports both patterns unsupported cleanly.
        let ed = handle_op(
            &backend,
            "inspect_control_state",
            &json!({
                "target": { "hwnd": 1001, "expected_pid": 4242 },
                "selector": { "role": "Edit", "name": "Ask ChatGPT" }
            }),
            None,
        )
        .unwrap();
        assert_eq!(ed["patterns"]["toggle"]["supported"], false);
        assert_eq!(ed["patterns"]["selection_item"]["supported"], false);

        // Ambiguous RadioButton, offscreen CheckBox, password Edit, and PID mismatch fail closed.
        assert!(handle_op(&backend, "inspect_control_state", &json!({
            "target": { "hwnd": 1001, "expected_pid": 4242 },
            "selector": { "role": "RadioButton" }
        }), None).is_err());
        assert!(handle_op(&backend, "inspect_control_state", &json!({
            "target": { "hwnd": 1001, "expected_pid": 4242 },
            "selector": { "role": "CheckBox", "name": "Hidden Option" }
        }), None).is_err());
        assert!(handle_op(&backend, "inspect_control_state", &json!({
            "target": { "hwnd": 1001, "expected_pid": 4242 },
            "selector": { "role": "Edit", "name": "Secret Password" }
        }), None).is_err());
        assert!(handle_op(&backend, "inspect_control_state", &json!({
            "target": { "hwnd": 1001, "expected_pid": 9999 },
            "selector": { "role": "CheckBox", "name": "Enable Sync" }
        }), None).is_err());
    }
    #[test]
    fn get_dibits_scanline_contract_and_crop_bounds_fail_closed() {
        assert!(win32::validate_get_dibits_scanlines(1080, 1080).is_ok());
        assert!(win32::validate_get_dibits_scanlines(0, 1080).is_err());
        assert!(win32::validate_get_dibits_scanlines(-1, 1080).is_err());
        assert!(win32::validate_get_dibits_scanlines(540, 1080).is_err());
        assert!(win32::validate_get_dibits_scanlines(1080, 0).is_err());

        let desk = win32::RectPx { x: -1920, y: 0, width: 5760, height: 2160 };
        let valid_neg = win32::RectPx { x: -1920, y: 100, width: 640, height: 480 };
        assert!(win32::validate_crop_within_bounds(&valid_neg, &desk).is_ok());
        let oob_neg = win32::RectPx { x: -1921, y: 0, width: 640, height: 480 };
        assert!(win32::validate_crop_within_bounds(&oob_neg, &desk).is_err());
    }

    #[test]
    fn inspect_window_text_scoped_filters_and_truthful_completeness() {
        let backend = mock::MockGuiBackend;

        let full = handle_op(
            &backend,
            "inspect_window_text",
            &json!({ "hwnd": 1001, "format": "json" }),
            None,
        )
        .unwrap();
        assert_eq!(full["stats"]["filtered"], false);
        assert_eq!(full["stats"]["complete"], true);

        let inter = handle_op(
            &backend,
            "inspect_window_text",
            &json!({ "hwnd": 1001, "format": "json", "interactive_only": true }),
            None,
        )
        .unwrap();
        assert_eq!(inter["stats"]["filtered"], true);
        assert_eq!(inter["stats"]["complete"], true);
        let inter_nodes = inter["nodes"].as_array().unwrap();
        assert!(!inter_nodes.is_empty());
        assert!(inter_nodes.iter().all(|n| n["role"] != "Text"));

        let by_aid = handle_op(
            &backend,
            "inspect_window_text",
            &json!({
                "hwnd": 1001,
                "format": "json",
                "roles": ["Edit", "Button"],
                "automation_id": "composer_edit",
                "name_contains": "comp"
            }),
            None,
        )
        .unwrap();
        let aid_nodes = by_aid["nodes"].as_array().unwrap();
        assert_eq!(aid_nodes.len(), 1);
        assert_eq!(aid_nodes[0]["role"], "Edit");
        assert_eq!(aid_nodes[0]["name"], "Composer");

        let scoped = handle_op(
            &backend,
            "inspect_window_text",
            &json!({
                "hwnd": 1001,
                "format": "json",
                "root_selector": { "role": "Document", "name": "Synthetic Conversation" }
            }),
            None,
        )
        .unwrap();
        assert_eq!(scoped["stats"]["filtered"], true);
        assert_eq!(scoped["stats"]["scoped_root"], "Document \"Synthetic Conversation\"");
        let scoped_nodes = scoped["nodes"].as_array().unwrap();
        assert!(scoped_nodes.iter().any(|n| n["name"] == "Latest visible message text"));
        assert!(!scoped_nodes.iter().any(|n| n["name"] == "Composer"));

        assert!(handle_op(
            &backend,
            "inspect_window_text",
            &json!({
                "hwnd": 1001,
                "root_selector": { "role": "Group", "name": "Nonexistent" }
            }),
            None,
        )
        .is_err());

        let trunc = handle_op(
            &backend,
            "inspect_window_text",
            &json!({ "hwnd": 1001, "format": "json", "max_nodes": 1 }),
            None,
        )
        .unwrap();
        assert_eq!(trunc["stats"]["truncated"], true);
        assert_eq!(trunc["stats"]["complete"], false);

        for bad in [
            json!({ "hwnd": 1001, "interactive_only": "yes" }),
            json!({ "hwnd": 1001, "roles": [] }),
            json!({ "hwnd": 1001, "name_contains": "" }),
            json!({ "hwnd": 1001, "automation_id": "" }),
            json!({ "hwnd": 1001, "root_selector": { "role": "Document", "extra": 1 } }),
        ] {
            assert!(
                handle_op(&backend, "inspect_window_text", &bad, None).is_err(),
                "expected error for {bad}"
            );
        }
    }


    pub(crate) static SNAPSHOT_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn snapshot_refs_opt_in_and_fail_closed_resolution() {
        let _env_guard = SNAPSHOT_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let backend = mock::MockGuiBackend;
        let tmp_dir = std::env::temp_dir().join(format!(
            "smh_read_snap_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::env::set_var("SMH_UIA_SNAPSHOT_DIR", &tmp_dir);

        // 1. Default inspect omits snapshot metadata and ref prefixes.
        let default_res = handle_op(
            &backend,
            "inspect_window_text",
            &json!({"hwnd": 1001, "expected_pid": 4242, "format": "compact"}),
            None,
        )
        .expect("default inspect");
        assert!(default_res.get("snapshot_id").is_none());
        assert!(!default_res["nodes_text"].as_str().unwrap().starts_with("e1 "));

        // 2. Opt-in include_refs=true persists snapshot and prefixes compact lines with e1..eN.
        let snap_res = handle_op(
            &backend,
            "inspect_window_text",
            &json!({
                "hwnd": 1001,
                "expected_pid": 4242,
                "format": "json",
                "include_refs": true,
                "ref_ttl_ms": 60_000
            }),
            None,
        )
        .expect("snapshot inspect");
        let snapshot_id = snap_res["snapshot_id"].as_str().expect("snapshot_id").to_string();
        assert_eq!(snap_res["snapshot_ttl_ms"], 60_000);
        let nodes = snap_res["nodes"].as_array().expect("nodes array");
        assert!(nodes.len() >= 5);
        assert_eq!(snap_res["ref_count"].as_u64().unwrap() as usize, nodes.len());
        // Password nodes must never appear or receive refs.
        assert!(!nodes.iter().any(|n| n["name"].as_str().unwrap_or("").contains("Password")));
        assert!(!nodes.iter().any(|n| n["name"].as_str().unwrap_or("").contains("Secret")));

        // Find Enable Sync ref and resolve it via inspect_control_state with @eN notation.
        let sync_ref = nodes
            .iter()
            .find(|n| n["name"] == "Enable Sync")
            .and_then(|n| n["ref"].as_str())
            .expect("Enable Sync ref")
            .to_string();
        let state_res = handle_op(
            &backend,
            "inspect_control_state",
            &json!({
                "hwnd": 1001,
                "expected_pid": 4242,
                "element_ref": {
                    "snapshot_id": snapshot_id,
                    "ref": format!("@{sync_ref}")
                }
            }),
            None,
        )
        .expect("inspect_control_state by element_ref");
        assert_eq!(state_res["element"]["name"], "Enable Sync");
        assert_eq!(state_res["patterns"]["toggle"]["state"], "indeterminate");
        assert_eq!(state_res["resolved_ref"]["ref"], sync_ref);
        assert_eq!(state_res["resolved_ref"]["re_resolved_fresh"], true);

        // 3. Reject selector + element_ref together, invalid ref_ttl_ms, unknown ref, wrong hwnd.
        assert!(handle_op(
            &backend,
            "inspect_control_state",
            &json!({
                "hwnd": 1001,
                "expected_pid": 4242,
                "selector": {"role": "CheckBox", "name": "Enable Sync"},
                "element_ref": {"snapshot_id": snapshot_id, "ref": sync_ref}
            }),
            None,
        )
        .is_err());
        assert!(handle_op(
            &backend,
            "inspect_window_text",
            &json!({"hwnd": 1001, "include_refs": true, "ref_ttl_ms": 1000}),
            None,
        )
        .is_err());
        assert!(handle_op(
            &backend,
            "inspect_control_state",
            &json!({
                "hwnd": 1001,
                "expected_pid": 4242,
                "element_ref": {"snapshot_id": snapshot_id, "ref": "e999"}
            }),
            None,
        )
        .is_err());
        assert!(handle_op(
            &backend,
            "inspect_control_state",
            &json!({
                "hwnd": 1002,
                "expected_pid": 4343,
                "element_ref": {"snapshot_id": snapshot_id, "ref": sync_ref}
            }),
            None,
        )
        .is_err());

        // 4. Stale/mutated runtime_id in snapshot fails closed on fresh UIA re-resolution.
        let snap_path = tmp_dir.join(format!("{snapshot_id}.json"));
        let mut snap_val: Value =
            serde_json::from_str(&std::fs::read_to_string(&snap_path).unwrap()).unwrap();
        for r in snap_val["refs"].as_array_mut().unwrap() {
            if r["ref_id"] == sync_ref {
                r["runtime_id"] = json!([99, 99, 99]);
            }
        }
        std::fs::write(&snap_path, serde_json::to_vec(&snap_val).unwrap()).unwrap();
        let stale_err = handle_op(
            &backend,
            "inspect_control_state",
            &json!({
                "hwnd": 1001,
                "expected_pid": 4242,
                "element_ref": {"snapshot_id": snapshot_id, "ref": sync_ref}
            }),
            None,
        )
        .unwrap_err();
        assert!(stale_err.contains("found no matching"), "unexpected err: {stale_err}");

        // 5. Expired snapshot fails closed.
        snap_val["expires_at_ms"] = json!(1);
        std::fs::write(&snap_path, serde_json::to_vec(&snap_val).unwrap()).unwrap();
        let exp_err = handle_op(
            &backend,
            "inspect_control_state",
            &json!({
                "hwnd": 1001,
                "expected_pid": 4242,
                "element_ref": {"snapshot_id": snapshot_id, "ref": sync_ref}
            }),
            None,
        )
        .unwrap_err();
        assert!(exp_err.contains("expired"), "unexpected err: {exp_err}");

        std::env::remove_var("SMH_UIA_SNAPSHOT_DIR");
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn incremental_snapshots_unchanged_delta_full_fallbacks_and_reflow_readback() {
        let _env_guard = SNAPSHOT_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let backend = mock::MockGuiBackend;
        let tmp_dir = std::env::temp_dir().join(format!(
            "smh_read_inc_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::env::set_var("SMH_UIA_SNAPSHOT_DIR", &tmp_dir);

        // 1. Baseline snapshot
        let s1 = handle_op(
            &backend,
            "inspect_window_text",
            &json!({"hwnd": 1001, "expected_pid": 4242, "format": "compact", "include_refs": true}),
            None,
        )
        .expect("baseline");
        let sid1 = s1["snapshot_id"].as_str().unwrap().to_string();

        // 2. Identical follow-up -> snapshot_mode = "unchanged" (omits nodes_text, new snapshot_id)
        let s2 = handle_op(
            &backend,
            "inspect_window_text",
            &json!({"hwnd": 1001, "expected_pid": 4242, "format": "compact", "previous_snapshot_id": sid1}),
            None,
        )
        .expect("unchanged");
        assert_eq!(s2["snapshot_mode"], "unchanged");
        assert!(s2.get("nodes_text").is_none());
        let sid2 = s2["snapshot_id"].as_str().unwrap().to_string();
        assert_ne!(sid1, sid2);
        assert_eq!(s2["unchanged_count"], s2["ref_count"]);

        // 3. Mutate baseline on disk to simulate 1 changed node -> snapshot_mode = "delta"
        let snap2_path = tmp_dir.join(format!("{sid2}.json"));
        let mut snap2_val: Value =
            serde_json::from_str(&std::fs::read_to_string(&snap2_path).unwrap()).unwrap();
        snap2_val["refs"][0]["name"] = json!("Old Name");
        std::fs::write(&snap2_path, serde_json::to_vec(&snap2_val).unwrap()).unwrap();

        let s3 = handle_op(
            &backend,
            "inspect_window_text",
            &json!({"hwnd": 1001, "expected_pid": 4242, "format": "compact", "previous_snapshot_id": sid2}),
            None,
        )
        .expect("delta");
        assert_eq!(s3["snapshot_mode"], "delta");
        assert!(s3.get("nodes_text").is_none());
        assert_eq!(s3["delta"]["changed"].as_array().unwrap().len(), 1);
        assert_eq!(s3["delta"]["changed"][0]["changed_fields"], json!(["name"]));

        // 4. Incompatible query parameters -> explicit full fallback
        let s4 = handle_op(
            &backend,
            "inspect_window_text",
            &json!({
                "hwnd": 1001,
                "expected_pid": 4242,
                "format": "compact",
                "interactive_only": true,
                "previous_snapshot_id": sid2
            }),
            None,
        )
        .expect("incompatible fallback");
        assert_eq!(s4["snapshot_mode"], "full");
        assert_eq!(s4["fallback_reason"], "incompatible_query_parameters");
        assert!(s4.get("nodes_text").is_some());

        // 5. Missing baseline -> explicit full fallback
        let s5 = handle_op(
            &backend,
            "inspect_window_text",
            &json!({
                "hwnd": 1001,
                "expected_pid": 4242,
                "format": "compact",
                "previous_snapshot_id": "snap_missing_99999"
            }),
            None,
        )
        .expect("missing fallback");
        assert_eq!(s5["snapshot_mode"], "full");
        assert_eq!(s5["fallback_reason"], "baseline_missing_or_invalid");

        // 6. Truncated read must NOT infer deletions -> explicit full fallback
        let s6 = handle_op(
            &backend,
            "inspect_window_text",
            &json!({
                "hwnd": 1001,
                "expected_pid": 4242,
                "format": "compact",
                "max_nodes": 2,
                "previous_snapshot_id": sid2
            }),
            None,
        )
        .expect("truncated fallback");
        assert_eq!(s6["snapshot_mode"], "full");
        assert_eq!(s6["fallback_reason"], "incomplete_or_truncated_read");

        // 7. Reject previous_snapshot_id with include_refs=false
        assert!(handle_op(
            &backend,
            "inspect_window_text",
            &json!({"hwnd": 1001, "include_refs": false, "previous_snapshot_id": sid2}),
            None,
        )
        .is_err());

        // 8. Multiline reflow readback: bounds changed in snapshot, same runtime_id -> exact match succeeds
        let reflow_snap = json!({
            "version": 1,
            "owner": "smh-uia-snapshot-v1",
            "snapshot_id": "snap_reflow_test_01",
            "created_at_ms": smh_windows_uia_patterns::snapshots::now_epoch_ms(),
            "expires_at_ms": smh_windows_uia_patterns::snapshots::now_epoch_ms() + 60_000,
            "hwnd": 1001,
            "pid": 4242,
            "process_creation_time_100ns": 0,
            "window_class": "SmhMockWindow",
            "filtered": false,
            "complete": true,
            "truncated": false,
            "timed_out": false,
            "refs": [{
                "ref_id": "e1",
                "role": "Edit",
                "name": "Composer",
                "automation_id": "composer",
                "runtime_id": [42, 1001, 3],
                "bounds_px": [116, 280, 220, 999],
                "is_enabled": true
            }]
        });
        std::fs::write(tmp_dir.join("snap_reflow_test_01.json"), serde_json::to_vec(&reflow_snap).unwrap()).unwrap();
        let v_ok = handle_op(
            &backend,
            "verify_control_value",
            &json!({
                "hwnd": 1001,
                "expected_pid": 4242,
                "element_ref": {"snapshot_id": "snap_reflow_test_01", "ref": "e1"},
                "expected_value": "Draft message body"
            }),
            None,
        )
        .expect("reflow verify_control_value");
        assert_eq!(v_ok["exact_match"], true);
        assert_eq!(v_ok["resolved_ref"]["re_resolved_fresh"], true);

        std::env::remove_var("SMH_UIA_SNAPSHOT_DIR");
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn request_local_cache_opt_in_parity_redaction_and_delta_compatibility() {
        let _env_guard = SNAPSHOT_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let backend = mock::MockGuiBackend;
        let tmp_dir = std::env::temp_dir().join(format!("smh_read_cache_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::env::set_var("SMH_UIA_SNAPSHOT_DIR", &tmp_dir);

        let uncached = handle_op(
            &backend,
            "inspect_window_text",
            &json!({"hwnd": 1001, "expected_pid": 4242, "format": "json", "include_refs": true, "include_control_states": true}),
            None,
        ).expect("uncached");
        assert!(uncached["stats"].get("cache_mode").is_none());
        let sid1 = uncached["snapshot_id"].as_str().unwrap().to_string();

        let cached_full = handle_op(
            &backend,
            "inspect_window_text",
            &json!({"hwnd": 1001, "expected_pid": 4242, "format": "json", "include_refs": true, "include_control_states": true, "use_cache": true}),
            None,
        ).expect("cached_full");
        assert_eq!(cached_full["stats"]["cache_mode"], "request_local");
        assert_eq!(cached_full["stats"]["cache_properties_count"], 11);
        assert_eq!(cached_full["stats"]["redacted_password_nodes"], uncached["stats"]["redacted_password_nodes"]);
        assert_eq!(cached_full["nodes"], uncached["nodes"]);

        let cached_delta = handle_op(
            &backend,
            "inspect_window_text",
            &json!({"hwnd": 1001, "expected_pid": 4242, "format": "json", "include_control_states": true, "previous_snapshot_id": sid1, "use_cache": true}),
            None,
        ).expect("cached_delta");
        assert_eq!(cached_delta["snapshot_mode"], "unchanged");
        assert_eq!(cached_delta["stats"]["cache_mode"], "request_local");

        assert!(handle_op(
            &backend,
            "inspect_window_text",
            &json!({"hwnd": 1001, "use_cache": "yes"}),
            None,
        ).is_err());

        std::env::remove_var("SMH_UIA_SNAPSHOT_DIR");
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn step50b_inspect_control_state_exposes_extended_pattern_states() {
        let backend = crate::mock::MockGuiBackend;
        let res = handle_op(
            &backend,
            "inspect_control_state",
            &json!({
                "hwnd": 1001,
                "expected_pid": 4242,
                "selector": { "role": "RadioButton", "name": "Option A", "automation_id": "opt_a" }
            }),
            None,
        ).unwrap();
        assert_eq!(res["patterns"]["selection_item"]["supported"], true);
        assert_eq!(res["patterns"]["scroll_item"]["supported"], true);
        assert_eq!(res["patterns"]["expand_collapse"]["supported"], false);
        assert_eq!(res["patterns"]["scroll"]["supported"], false);
        assert_eq!(res["patterns"]["range_value"]["supported"], false);

        // Default inspect_window_text omits optional pattern fields (zero default overhead)
        let default_tree = handle_op(
            &backend,
            "inspect_window_text",
            &json!({ "hwnd": 1001, "expected_pid": 4242, "format": "json" }),
            None,
        ).unwrap();
        for node in default_tree["nodes"].as_array().unwrap() {
            assert!(node.get("expand_collapse_state").is_none());
            assert!(node.get("range_value").is_none());
        }
    }

    #[test]
    fn step52b2_capture_screen_unchanged_short_circuit_skips_encode_and_stage() {
        let backend = crate::mock::MockGuiBackend;
        let tmp = std::env::temp_dir().join(format!(
            "smh_step52b2_unchanged_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let first = handle_op(
            &backend,
            "capture_screen",
            &json!({
                "target_type": "display",
                "display_id": "DISPLAY1",
                "format": "jpeg"
            }),
            Some(&tmp),
        )
        .unwrap();
        let sha = first["frame_sha256"].as_str().unwrap().to_string();
        assert_eq!(sha.len(), 64);
        assert_eq!(first["unchanged"], false);
        assert_eq!(first["artifact_skipped"], false);
        assert!(first["encoded_bytes"].as_u64().unwrap() > 0);
        assert!(first.get("smh_artifact_stage").is_some());
        assert!(tmp.join("capture.jpg").exists());

        std::fs::remove_file(tmp.join("capture.jpg")).unwrap();
        let second = handle_op(
            &backend,
            "capture_screen",
            &json!({
                "target_type": "display",
                "display_id": "DISPLAY1",
                "format": "jpeg",
                "previous_frame_sha256": sha.to_ascii_uppercase()
            }),
            Some(&tmp),
        )
        .unwrap();
        assert_eq!(second["frame_sha256"], sha);
        assert_eq!(second["unchanged"], true);
        assert_eq!(second["artifact_skipped"], true);
        assert_eq!(second["encoded_bytes"], 0);
        assert_eq!(second["estimated_artifact_chunks"], 0);
        assert_eq!(second["timings_ms"]["encode_ms"], 0);
        assert!(second.get("smh_artifact_stage").is_none());
        assert!(!tmp.join("capture.jpg").exists());

        let forced = handle_op(
            &backend,
            "capture_screen",
            &json!({
                "target_type": "display",
                "display_id": "DISPLAY1",
                "format": "jpeg",
                "previous_frame_sha256": sha,
                "skip_stage_if_unchanged": false
            }),
            Some(&tmp),
        )
        .unwrap();
        assert_eq!(forced["unchanged"], true);
        assert_eq!(forced["artifact_skipped"], false);
        assert!(forced["encoded_bytes"].as_u64().unwrap() > 0);
        assert!(forced.get("smh_artifact_stage").is_some());
        assert!(tmp.join("capture.jpg").exists());

        let diff_sha = "0".repeat(64);
        let changed = handle_op(
            &backend,
            "capture_screen",
            &json!({
                "target_type": "display",
                "display_id": "DISPLAY1",
                "format": "jpeg",
                "previous_frame_sha256": diff_sha
            }),
            Some(&tmp),
        )
        .unwrap();
        assert_eq!(changed["unchanged"], false);
        assert_eq!(changed["artifact_skipped"], false);
        assert!(changed.get("smh_artifact_stage").is_some());

        assert!(handle_op(
            &backend,
            "capture_screen",
            &json!({
                "target_type": "display",
                "display_id": "DISPLAY1",
                "previous_frame_sha256": "not-a-sha"
            }),
            Some(&tmp),
        )
        .is_err());
        assert!(handle_op(
            &backend,
            "capture_screen",
            &json!({
                "target_type": "display",
                "display_id": "DISPLAY1",
                "skip_stage_if_unchanged": "yes"
            }),
            Some(&tmp),
        )
        .is_err());

        let elem1 = handle_op(
            &backend,
            "capture_element",
            &json!({
                "hwnd": 1001,
                "expected_pid": 4242,
                "selector": { "role": "RadioButton", "name": "Option A", "automation_id": "opt_a" },
                "format": "jpeg"
            }),
            Some(&tmp),
        )
        .unwrap();
        let elem_sha = elem1["frame_sha256"].as_str().unwrap().to_string();
        assert_eq!(elem1["unchanged"], false);
        assert_eq!(elem1["artifact_skipped"], false);
        assert!(elem1.get("smh_artifact_stage").is_some());

        let elem2 = handle_op(
            &backend,
            "capture_element",
            &json!({
                "hwnd": 1001,
                "expected_pid": 4242,
                "selector": { "role": "RadioButton", "name": "Option A", "automation_id": "opt_a" },
                "format": "jpeg",
                "previous_frame_sha256": elem_sha
            }),
            Some(&tmp),
        )
        .unwrap();
        assert_eq!(elem2["unchanged"], true);
        assert_eq!(elem2["artifact_skipped"], true);
        assert_eq!(elem2["encoded_bytes"], 0);
        assert!(elem2.get("smh_artifact_stage").is_none());

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
