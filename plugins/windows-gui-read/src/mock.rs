//! Deterministic synthetic GUI fixtures for unit and E2E testing.
//! Never accesses real Windows desktops, monitors, or user windows.

use crate::codec::RawRgbImage;
use crate::uia::{filter_and_bound_nodes, InspectWindowOptions, RawUiNode, WindowTextInspection};
use crate::win32::{
    validate_capture_bounds, CapturedFrame, DisplayInfo, GuiBackend, RectPx, WindowInfo,
};

pub struct MockGuiBackend;

impl MockGuiBackend {
    fn synthetic_rgb(width: u32, height: u32, seed: u8) -> RawRgbImage {
        let mut rgb = vec![0u8; (width as usize) * (height as usize) * 3];
        for y in 0..height as usize {
            for x in 0..width as usize {
                let idx = (y * width as usize + x) * 3;
                rgb[idx] = ((x.wrapping_mul(3) + seed as usize) & 0xFF) as u8;
                rgb[idx + 1] = ((y.wrapping_mul(5) + seed as usize) & 0xFF) as u8;
                rgb[idx + 2] = (((x ^ y) + seed as usize) & 0xFF) as u8;
            }
        }
        RawRgbImage { width, height, rgb }
    }
}

impl GuiBackend for MockGuiBackend {
    fn backend_kind(&self) -> &'static str {
        "mock_synthetic"
    }

    fn list_displays(&self) -> Result<Vec<DisplayInfo>, String> {
        Ok(vec![
            DisplayInfo {
                id: "DISPLAY1".into(),
                name: r"\\.\DISPLAY1".into(),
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
            DisplayInfo {
                id: "DISPLAY2".into(),
                name: r"\\.\DISPLAY2".into(),
                is_primary: false,
                bounds_px: RectPx {
                    x: 1920,
                    y: 0,
                    width: 2560,
                    height: 1440,
                },
                dpi_x: 144,
                dpi_y: 144,
                scale_factor: 1.5,
            },
        ])
    }

    fn list_windows(&self) -> Result<Vec<WindowInfo>, String> {
        Ok(vec![
            WindowInfo {
                hwnd: 1001,
                title: "SMH Synthetic Main Window".into(),
                class_name: "SmhMockWindow".into(),
                pid: 4242,
                display_id: Some("DISPLAY1".into()),
                bounds_px: RectPx {
                    x: 100,
                    y: 120,
                    width: 320,
                    height: 240,
                },
                dpi: 96,
                scale_factor: 1.0,
                is_minimized: false,
                is_visible: true,
            },
            WindowInfo {
                hwnd: 1002,
                title: "SMH Synthetic HiDPI Window".into(),
                class_name: "SmhMockHiDpi".into(),
                pid: 4343,
                display_id: Some("DISPLAY2".into()),
                bounds_px: RectPx {
                    x: 2000,
                    y: 100,
                    width: 480,
                    height: 320,
                },
                dpi: 144,
                scale_factor: 1.5,
                is_minimized: false,
                is_visible: true,
            },
            WindowInfo {
                hwnd: 1003,
                title: "SMH Minimized Window".into(),
                class_name: "SmhMockMin".into(),
                pid: 4444,
                display_id: Some("DISPLAY1".into()),
                bounds_px: RectPx {
                    x: 0,
                    y: 0,
                    width: 0,
                    height: 0,
                },
                dpi: 96,
                scale_factor: 1.0,
                is_minimized: true,
                is_visible: true,
            },
            WindowInfo {
                hwnd: 1004,
                title: "SMH Oversized Synthetic Window".into(),
                class_name: "SmhMockLarge".into(),
                pid: 4545,
                display_id: Some("DISPLAY2".into()),
                bounds_px: RectPx {
                    x: 1920,
                    y: 0,
                    width: 1200,
                    height: 800,
                },
                dpi: 144,
                scale_factor: 1.5,
                is_minimized: false,
                is_visible: true,
            },
            WindowInfo {
                hwnd: 1005,
                title: "SMH Protected Window (PrintWindow Fail)".into(),
                class_name: "SmhMockProtected".into(),
                pid: 4646,
                display_id: Some("DISPLAY1".into()),
                bounds_px: RectPx {
                    x: 200,
                    y: 200,
                    width: 400,
                    height: 300,
                },
                dpi: 96,
                scale_factor: 1.0,
                is_minimized: false,
                is_visible: true,
            },
            WindowInfo {
                hwnd: 1006,
                title: "SMH Hidden Window".into(),
                class_name: "SmhMockHidden".into(),
                pid: 4747,
                display_id: Some("DISPLAY1".into()),
                bounds_px: RectPx {
                    x: 50,
                    y: 50,
                    width: 300,
                    height: 200,
                },
                dpi: 96,
                scale_factor: 1.0,
                is_minimized: false,
                is_visible: false,
            },
            WindowInfo {
                hwnd: 1007,
                title: "SMH Extreme Bounds Window".into(),
                class_name: "SmhMockHuge".into(),
                pid: 4848,
                display_id: Some("DISPLAY2".into()),
                bounds_px: RectPx {
                    x: 1920,
                    y: 0,
                    width: 10_000,
                    height: 5_000,
                },
                dpi: 144,
                scale_factor: 1.5,
                is_minimized: false,
                is_visible: true,
            },
        ])
    }

    fn capture_display(&self, display_id: &str) -> Result<CapturedFrame, String> {
        let displays = self.list_displays()?;
        let Some(d) = displays.into_iter().find(|d| d.id == display_id) else {
            return Err(format!("unknown display_id: {display_id}"));
        };
        validate_capture_bounds(&d.bounds_px)?;
        // Synthetic capture uses compact dimensions unless scaled; reports full physical bounds.
        let (w, h, seed) = if d.id == "DISPLAY1" {
            (320, 180, 17)
        } else {
            (400, 225, 91)
        };
        Ok(CapturedFrame {
            image: Self::synthetic_rgb(w, h, seed),
            target_bounds_px: d.bounds_px,
            dpi_x: d.dpi_x,
            dpi_y: d.dpi_y,
            scale_factor: d.scale_factor,
            display_id: Some(d.id),
            hwnd: None,
        })
    }

    fn capture_desktop(&self) -> Result<CapturedFrame, String> {
        let displays = self.list_displays()?;
        if displays.is_empty() {
            return Err("no displays available for desktop capture".into());
        }
        let min_x = displays.iter().map(|d| d.bounds_px.x as i64).min().unwrap();
        let min_y = displays.iter().map(|d| d.bounds_px.y as i64).min().unwrap();
        let max_x = displays
            .iter()
            .map(|d| d.bounds_px.x as i64 + d.bounds_px.width as i64)
            .max()
            .unwrap();
        let max_y = displays
            .iter()
            .map(|d| d.bounds_px.y as i64 + d.bounds_px.height as i64)
            .max()
            .unwrap();
        let bounds_px = RectPx {
            x: i32::try_from(min_x).map_err(|_| "virtual desktop x overflow".to_string())?,
            y: i32::try_from(min_y).map_err(|_| "virtual desktop y overflow".to_string())?,
            width: u32::try_from(max_x - min_x)
                .map_err(|_| "virtual desktop width overflow".to_string())?,
            height: u32::try_from(max_y - min_y)
                .map_err(|_| "virtual desktop height overflow".to_string())?,
        };
        validate_capture_bounds(&bounds_px)?;
        let primary = displays
            .iter()
            .find(|d| d.is_primary)
            .unwrap_or(&displays[0]);
        Ok(CapturedFrame {
            image: Self::synthetic_rgb(480, 180, 42),
            target_bounds_px: bounds_px,
            dpi_x: primary.dpi_x,
            dpi_y: primary.dpi_y,
            scale_factor: primary.scale_factor,
            display_id: None,
            hwnd: None,
        })
    }

    fn capture_window(&self, hwnd: u64) -> Result<CapturedFrame, String> {
        let windows = self.list_windows()?;
        let Some(w) = windows.into_iter().find(|w| w.hwnd == hwnd) else {
            return Err(format!("unknown or inaccessible window hwnd: {hwnd}"));
        };
        if !w.is_visible {
            return Err(format!(
                "window hwnd {hwnd} is hidden and cannot be captured"
            ));
        }
        if w.is_minimized {
            return Err(format!(
                "window hwnd {hwnd} is minimized and cannot be captured"
            ));
        }
        // Validate raw pixel/byte bounds BEFORE any pixel buffer allocation.
        validate_capture_bounds(&w.bounds_px)?;
        // Simulate PrintWindow failure (e.g. protected/excluded window): MUST fail closed
        // with zero fallback to desktop/monitor capture.
        if hwnd == 1005 {
            return Err(
                "window capture failed (PrintWindow returned false; desktop fallback is disabled to prevent capturing occluding windows)"
                    .to_string(),
            );
        }
        let seed = (hwnd % 251) as u8;
        Ok(CapturedFrame {
            image: Self::synthetic_rgb(w.bounds_px.width, w.bounds_px.height, seed),
            target_bounds_px: w.bounds_px,
            dpi_x: w.dpi,
            dpi_y: w.dpi,
            scale_factor: w.scale_factor,
            display_id: w.display_id,
            hwnd: Some(w.hwnd),
        })
    }

    fn inspect_window_text(
        &self,
        hwnd: u64,
        opts: &InspectWindowOptions,
    ) -> Result<WindowTextInspection, String> {
        let windows = self.list_windows()?;
        let Some(w) = windows.into_iter().find(|w| w.hwnd == hwnd) else {
            return Err(format!("unknown or inaccessible window hwnd: {hwnd}"));
        };
        if !w.is_visible {
            return Err(format!(
                "window hwnd {hwnd} is hidden and cannot be inspected"
            ));
        }
        if w.is_minimized {
            return Err(format!(
                "window hwnd {hwnd} is minimized and cannot be inspected"
            ));
        }
        if let Some(expected_pid) = opts.expected_pid {
            if w.pid != expected_pid {
                return Err(format!(
                    "window hwnd {hwnd} pid mismatch: expected {expected_pid}, actual {}",
                    w.pid
                ));
            }
        }
        let raw_nodes = vec![
            RawUiNode {
                role: "Document".into(),
                name: "Synthetic Conversation".into(),
                value: None,
                bounds_px: RectPx { x: w.bounds_px.x + 10, y: w.bounds_px.y + 10, width: 280, height: 140 },
                enabled: true,
                focused: false,
                is_offscreen: false,
                is_password: false,
            },
            RawUiNode {
                role: "Text".into(),
                name: "Latest visible message text".into(),
                value: None,
                bounds_px: RectPx { x: w.bounds_px.x + 16, y: w.bounds_px.y + 40, width: 260, height: 24 },
                enabled: true,
                focused: false,
                is_offscreen: false,
                is_password: false,
            },
            RawUiNode {
                role: "Edit".into(),
                name: "Composer".into(),
                value: Some("Draft message body".into()),
                bounds_px: RectPx { x: w.bounds_px.x + 16, y: w.bounds_px.y + 160, width: 220, height: 32 },
                enabled: true,
                focused: true,
                is_offscreen: false,
                is_password: false,
            },
            RawUiNode {
                role: "Button".into(),
                name: "Send".into(),
                value: None,
                bounds_px: RectPx { x: w.bounds_px.x + 244, y: w.bounds_px.y + 160, width: 48, height: 32 },
                enabled: true,
                focused: false,
                is_offscreen: false,
                is_password: false,
            },
            RawUiNode {
                role: "Edit".into(),
                name: "Secret Token".into(),
                value: Some("top-secret-password-123".into()),
                bounds_px: RectPx { x: w.bounds_px.x + 16, y: w.bounds_px.y + 200, width: 120, height: 24 },
                enabled: true,
                focused: false,
                is_offscreen: false,
                is_password: true,
            },
            RawUiNode {
                role: "Edit".into(),
                name: "Account Password".into(),
                value: Some("another-secret-456".into()),
                bounds_px: RectPx { x: w.bounds_px.x + 140, y: w.bounds_px.y + 200, width: 120, height: 24 },
                enabled: true,
                focused: false,
                is_offscreen: false,
                is_password: false,
            },
            RawUiNode {
                role: "Text".into(),
                name: "Offscreen scrolled item".into(),
                value: None,
                bounds_px: RectPx { x: w.bounds_px.x + 16, y: w.bounds_px.y + 900, width: 200, height: 24 },
                enabled: true,
                focused: false,
                is_offscreen: true,
                is_password: false,
            },
        ];
        let total_descendants = raw_nodes.len();
        let (nodes, stats) = filter_and_bound_nodes(raw_nodes, opts, total_descendants, false, 1);
        Ok(WindowTextInspection {
            window: w,
            stats,
            nodes,
        })
    }
}
