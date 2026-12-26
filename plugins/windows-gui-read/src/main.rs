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
mod mock;
mod uia;
mod win32;

use serde_json::{json, Value};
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
        other => Err(format!("unsupported operation: {other}")),
    }
}

fn handle_capture(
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

    let frame = match target_type {
        "display" => {
            let Some(display_id) = args
                .get("display_id")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            else {
                return Err("target_type 'display' requires non-empty display_id".into());
            };
            backend.capture_display(display_id)?
        }
        "desktop" => backend.capture_desktop()?,
        "window" => {
            let Some(hwnd) = args.get("hwnd").and_then(Value::as_u64).filter(|&h| h > 0) else {
                return Err("target_type 'window' requires positive integer hwnd".into());
            };
            backend.capture_window(hwnd)?
        }
        other => {
            return Err(format!(
                "invalid target_type '{other}' (expected 'display', 'desktop', or 'window')"
            ));
        }
    };

    let scaled = frame.image.downscale_if_needed(max_width, max_height);
    let encoded = if ext == "png" {
        codec::encode_png(&scaled)
    } else {
        codec::encode_jpeg(&scaled, quality)
    };

    if encoded.len() > max_bytes {
        return Err(format!(
            "encoded {format} capture ({} bytes) exceeds max_bytes limit ({max_bytes}); reduce dimensions (max_width/max_height) or use format='jpeg'",
            encoded.len()
        ));
    }

    let filename = format!("capture.{ext}");
    fs::write(stage_dir.join(&filename), &encoded)
        .map_err(|e| format!("failed to write staged capture: {e}"))?;

    Ok(json!({
        "backend": backend.backend_kind(),
        "target_type": target_type,
        "display_id": frame.display_id,
        "hwnd": frame.hwnd,
        "coordinate_space": "physical_pixels",
        "target_bounds_px": frame.target_bounds_px,
        "capture_width_px": scaled.width,
        "capture_height_px": scaled.height,
        "dpi_x": frame.dpi_x,
        "dpi_y": frame.dpi_y,
        "scale_factor": frame.scale_factor,
        "format": if ext == "png" { "png" } else { "jpeg" },
        "encoded_bytes": encoded.len(),
        "smh_artifact_stage": {
            "file": filename,
            "mime_type": mime_type
        }
    }))
}

fn enforce_window_scope_with_env(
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

    let opts = uia::InspectWindowOptions {
        expected_pid,
        max_nodes,
        max_text_chars,
        max_total_chars,
        timeout_ms,
        include_offscreen,
    };

    let result = backend.inspect_window_text(hwnd, &opts)?;
    let backend_label = if backend.backend_kind() == "windows_win32_gdi" {
        "windows_win32_uia"
    } else {
        backend.backend_kind()
    };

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
    let resp = match handle_op(backend.as_ref(), op, &args, stage_dir.as_deref()) {
        Ok(result) => json!({ "ok": true, "result": result }),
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
        assert_eq!(res["stats"]["returned_nodes"], 4);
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
        assert_eq!(compact["stats"]["returned_nodes"], 4);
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
}
