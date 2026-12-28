//! Deterministic synthetic GUI fixtures for unit and E2E testing.
//! Never accesses real Windows desktops, monitors, or user windows.

use crate::codec::RawRgbImage;
use crate::uia::{
    evaluate_control_value_match, filter_and_bound_nodes, is_password_like_control,
    ControlPatternStates, ControlStateInspection, ControlValuePatternStatus, ControlValueVerification, InspectControlStateRequest, InspectWindowOptions, RawUiNode, SelectionItemPatternState, TogglePatternState,
    UiaResolutionDiagnostics, VerifiedControlElement, VerifyControlValueRequest,
    WindowTextInspection, MAX_VERIFY_VALUE_UTF8_BYTES, UIA_DPI_AWARENESS, UIA_TRAVERSAL_VIEW,
};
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
            window_geometry: None,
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
            window_geometry: None,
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
            window_geometry: None,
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
                automation_id: None,
                runtime_id: Some(vec![42, w.hwnd as i32, 1]),
                toggle_state: None,
                is_selected: None,
                expand_collapse_state: None,
                range_value: None,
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
                automation_id: None,
                runtime_id: Some(vec![42, w.hwnd as i32, 2]),
                toggle_state: None,
                is_selected: None,
                expand_collapse_state: None,
                range_value: None,
            },
            RawUiNode {
                role: "Edit".into(),
                name: "Composer".into(),
                automation_id: Some("composer_edit".into()),
                value: Some("Draft message body".into()),
                bounds_px: RectPx { x: w.bounds_px.x + 16, y: w.bounds_px.y + 160, width: 220, height: 32 },
                enabled: true,
                focused: true,
                is_offscreen: false,
                is_password: false,
                runtime_id: Some(vec![42, w.hwnd as i32, 3]),
                toggle_state: None,
                is_selected: None,
                expand_collapse_state: None,
                range_value: None,
            },
            RawUiNode {
                role: "Button".into(),
                name: "Send".into(),
                automation_id: Some("send_btn".into()),
                value: None,
                bounds_px: RectPx { x: w.bounds_px.x + 244, y: w.bounds_px.y + 160, width: 48, height: 32 },
                enabled: true,
                focused: false,
                is_offscreen: false,
                is_password: false,
                runtime_id: Some(vec![42, w.hwnd as i32, 4]),
                toggle_state: None,
                is_selected: None,
                expand_collapse_state: None,
                range_value: None,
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
                automation_id: None,
                runtime_id: None,
                toggle_state: None,
                is_selected: None,
                expand_collapse_state: None,
                range_value: None,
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
                automation_id: None,
                runtime_id: None,
                toggle_state: None,
                is_selected: None,
                expand_collapse_state: None,
                range_value: None,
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
                automation_id: None,
                runtime_id: Some(vec![42, w.hwnd as i32, 7]),
                toggle_state: None,
                is_selected: None,
                expand_collapse_state: None,
                range_value: None,
            },
            RawUiNode {
                role: "CheckBox".to_string(),
                name: "Enable Sync".to_string(),
                value: None,
                bounds_px: RectPx { x: 120, y: 310, width: 180, height: 28 },
                enabled: true,
                focused: false,
                is_offscreen: false,
                is_password: false,
                automation_id: Some("sync_chk".to_string()),
                runtime_id: Some(vec![42, w.hwnd as i32, 10]),
                toggle_state: Some("indeterminate".to_string()),
                is_selected: None,
                expand_collapse_state: None,
                range_value: None,
            },
            RawUiNode {
                role: "RadioButton".to_string(),
                name: "Option A".to_string(),
                value: None,
                bounds_px: RectPx { x: 120, y: 344, width: 140, height: 28 },
                enabled: true,
                focused: false,
                is_offscreen: false,
                is_password: false,
                automation_id: Some("opt_a".to_string()),
                runtime_id: Some(vec![42, w.hwnd as i32, 11]),
                toggle_state: None,
                is_selected: Some(false),
                expand_collapse_state: None,
                range_value: None,
            },
            RawUiNode {
                role: "RadioButton".to_string(),
                name: "Option B".to_string(),
                value: None,
                bounds_px: RectPx { x: 270, y: 344, width: 140, height: 28 },
                enabled: true,
                focused: false,
                is_offscreen: false,
                is_password: false,
                automation_id: None,
                runtime_id: Some(vec![42, w.hwnd as i32, 12]),
                toggle_state: None,
                is_selected: Some(true),
                expand_collapse_state: None,
                range_value: None,
            },
        ];
        let mut scoped_root_label: Option<String> = None;
        let scoped_nodes = if let Some(ref root_sel) = opts.root_selector {
            let matches: Vec<&RawUiNode> = raw_nodes
                .iter()
                .filter(|n| {
                    !n.is_password
                        && (opts.include_offscreen || !n.is_offscreen)
                        && n.role.eq_ignore_ascii_case(root_sel.role.trim())
                        && root_sel.name.as_ref().is_none_or(|want| n.name == *want)
                        && root_sel
                            .automation_id
                            .as_ref()
                            .is_none_or(|want| n.automation_id.as_deref() == Some(want.as_str()))
                })
                .collect();
            if matches.is_empty() {
                return Err(format!(
                    "root_selector matched no visible non-password control (role='{}')",
                    root_sel.role
                ));
            }
            if matches.len() > 1 {
                return Err(format!(
                    "root_selector is ambiguous: matched {} controls (role='{}'); specify name or automation_id",
                    matches.len(),
                    root_sel.role
                ));
            }
            let r_bounds = matches[0].bounds_px.clone();
            scoped_root_label = Some(if matches[0].name.is_empty() {
                matches[0].role.clone()
            } else {
                format!("{} \"{}\"", matches[0].role, matches[0].name)
            });
            raw_nodes
                .into_iter()
                .filter(|n| {
                    n.bounds_px.x >= r_bounds.x
                        && n.bounds_px.y >= r_bounds.y
                        && n.bounds_px.x + n.bounds_px.width as i32
                            <= r_bounds.x + r_bounds.width as i32
                        && n.bounds_px.y + n.bounds_px.height as i32
                            <= r_bounds.y + r_bounds.height as i32
                })
                .collect()
        } else {
            raw_nodes
        };
        let total_descendants = scoped_nodes.len();
        let (nodes, mut stats) =
            filter_and_bound_nodes(scoped_nodes, opts, total_descendants, false, 1);
        stats.scoped_root = scoped_root_label;
        if opts.use_cache {
            let mut prop_count = 7usize;
            if opts.automation_id.is_some() || opts.include_refs { prop_count += 1; }
            if opts.include_refs { prop_count += 1; }
            if opts.include_control_states { prop_count += 2; }
            stats.cache_mode = Some("request_local".to_string());
            stats.cache_properties_count = Some(prop_count);
        }
        Ok(WindowTextInspection {
            window: w,
            stats,
            nodes,
        })
    }

    fn verify_control_value(
        &self,
        hwnd: u64,
        req: &VerifyControlValueRequest,
    ) -> Result<ControlValueVerification, String> {
        let windows = self.list_windows()?;
        let w = windows
            .into_iter()
            .find(|w| w.hwnd == hwnd)
            .ok_or_else(|| format!("window hwnd {hwnd} not found"))?;
        if w.is_minimized || !w.is_visible {
            return Err(format!("window hwnd {hwnd} is minimized or not visible"));
        }
        if w.pid != req.expected_pid {
            return Err(format!(
                "window hwnd {hwnd} pid mismatch: expected {}, actual {}",
                req.expected_pid, w.pid
            ));
        }

        struct MockControl {
            role: &'static str,
            name: &'static str,
            automation_id: &'static str,
            runtime_id: Option<Vec<i32>>,
            bounds_px: RectPx,
            is_offscreen: bool,
            is_password: bool,
            value_source: &'static str,
            value: String,
        }

        let controls = vec![
            MockControl {
                role: "Edit",
                name: "Composer",
                automation_id: "composer",
                runtime_id: Some(vec![42, w.hwnd as i32, 3]),
                bounds_px: RectPx { x: w.bounds_px.x + 16, y: w.bounds_px.y + 160, width: 220, height: 32 },
                is_offscreen: false,
                is_password: false,
                value_source: "value_pattern",
                value: "Draft message body".to_string(),
            },
            MockControl {
                role: "Edit",
                name: "LongComposer",
                automation_id: "long-composer",
                runtime_id: Some(vec![42, w.hwnd as i32, 22]),
                bounds_px: RectPx { x: w.bounds_px.x + 16, y: w.bounds_px.y + 200, width: 220, height: 64 },
                is_offscreen: false,
                is_password: false,
                value_source: "text_pattern",
                value: mock_long_unicode_draft(),
            },
            MockControl {
                role: "Edit",
                name: "OversizedComposer",
                automation_id: "oversized-composer",
                runtime_id: Some(vec![42, w.hwnd as i32, 23]),
                bounds_px: RectPx { x: w.bounds_px.x + 16, y: w.bounds_px.y + 280, width: 220, height: 64 },
                is_offscreen: false,
                is_password: false,
                value_source: "value_pattern",
                value: "A".repeat(MAX_VERIFY_VALUE_UTF8_BYTES + 1024),
            },
            MockControl {
                role: "Edit",
                name: "Secret Token",
                automation_id: "secret-token",
                runtime_id: Some(vec![42, w.hwnd as i32, 24]),
                bounds_px: RectPx { x: w.bounds_px.x + 16, y: w.bounds_px.y + 360, width: 120, height: 24 },
                is_offscreen: false,
                is_password: true,
                value_source: "value_pattern",
                value: "top-secret-password-123".to_string(),
            },
            MockControl {
                role: "Edit",
                name: "Account Password",
                automation_id: "account-password",
                runtime_id: Some(vec![42, w.hwnd as i32, 25]),
                bounds_px: RectPx { x: w.bounds_px.x + 140, y: w.bounds_px.y + 360, width: 120, height: 24 },
                is_offscreen: false,
                is_password: false,
                value_source: "value_pattern",
                value: "another-secret-456".to_string(),
            },
            MockControl {
                role: "Edit",
                name: "OffscreenComposer",
                automation_id: "offscreen-composer",
                runtime_id: Some(vec![42, w.hwnd as i32, 26]),
                bounds_px: RectPx { x: w.bounds_px.x + 16, y: w.bounds_px.y + 900, width: 200, height: 24 },
                is_offscreen: true,
                is_password: false,
                value_source: "value_pattern",
                value: "hidden text".to_string(),
            },
            MockControl {
                role: "Edit",
                name: "DuplicateEdit",
                automation_id: "dup-1",
                runtime_id: Some(vec![42, w.hwnd as i32, 27]),
                bounds_px: RectPx { x: w.bounds_px.x + 16, y: w.bounds_px.y + 400, width: 100, height: 24 },
                is_offscreen: false,
                is_password: false,
                value_source: "value_pattern",
                value: "first".to_string(),
            },
            MockControl {
                role: "Edit",
                name: "DuplicateEdit",
                automation_id: "dup-2",
                runtime_id: Some(vec![42, w.hwnd as i32, 28]),
                bounds_px: RectPx { x: w.bounds_px.x + 120, y: w.bounds_px.y + 400, width: 100, height: 24 },
                is_offscreen: false,
                is_password: false,
                value_source: "value_pattern",
                value: "second".to_string(),
            },
        ];

        let mut diag = UiaResolutionDiagnostics {
            traversal_view: UIA_TRAVERSAL_VIEW.to_string(),
            dpi_awareness: UIA_DPI_AWARENESS.to_string(),
            total_descendants: controls.len(),
            role_matches: 0,
            offscreen_or_hr_skipped: 0,
            password_or_hr_skipped: 0,
            name_matches: 0,
            automation_id_matches: 0,
            bounds_matches: 0,
            final_matches: 0,
            sample_candidates: Vec::new(),
        };

        let mut matched: Vec<&MockControl> = Vec::new();
        for c in &controls {
            if !c.role.eq_ignore_ascii_case(req.selector.role.trim()) {
                continue;
            }
            diag.role_matches += 1;
            if is_password_like_control(c.role, c.name, c.is_password) {
                diag.password_or_hr_skipped += 1;
                continue;
            }
            if c.is_offscreen || c.bounds_px.width == 0 || c.bounds_px.height == 0 {
                diag.offscreen_or_hr_skipped += 1;
                continue;
            }
            let name_ok = match req.selector.name.as_deref() {
                Some(exp) if !exp.is_empty() => c.name == exp,
                _ => true,
            };
            if name_ok && req.selector.name.as_deref().is_some_and(|v| !v.is_empty()) {
                diag.name_matches += 1;
            }
            let id_ok = match req.selector.automation_id.as_deref() {
                Some(exp) if !exp.is_empty() => c.automation_id == exp,
                _ => true,
            };
            if id_ok && req.selector.automation_id.as_deref().is_some_and(|v| !v.is_empty()) {
                diag.automation_id_matches += 1;
            }
            let bounds_ok = match req.selector.expected_bounds_px.as_ref() {
                Some(exp) => c.bounds_px == *exp,
                None => true,
            };
            if bounds_ok && req.selector.expected_bounds_px.is_some() {
                diag.bounds_matches += 1;
            }
            let rt_ok = match req.selector.expected_runtime_id.as_deref() {
                Some(exp) if !exp.is_empty() => c.runtime_id.as_deref() == Some(exp),
                _ => true,
            };
            if name_ok && id_ok && bounds_ok && rt_ok {
                matched.push(c);
            }
        }

        diag.final_matches = matched.len();
        if matched.is_empty() {
            return Err(format!(
                "verify_control_value found no matching visible non-password control in hwnd {hwnd} ({})",
                diag.compact_summary()
            ));
        }
        if matched.len() > 1 {
            return Err(format!(
                "verify_control_value matched {} controls in hwnd {hwnd}; refine selector ({})",
                matched.len(),
                diag.compact_summary()
            ));
        }

        let c = matched[0];
        let cmp = evaluate_control_value_match(
            &c.value,
            false,
            req.expected_value.as_deref(),
            &req.expected_sha256,
        );
        Ok(ControlValueVerification {
            window: w,
            element: VerifiedControlElement {
                role: c.role.to_string(),
                name: c.name.to_string(),
                automation_id: c.automation_id.to_string(),
                bounds_px: c.bounds_px.clone(),
                enabled: true,
                focused: c.name == "Composer",
            },
            value_source: c.value_source.to_string(),
            exact_match: cmp.exact_match,
            normalized_lf_match: cmp.normalized_lf_match,
            truncated: cmp.truncated,
            max_utf8_bytes: MAX_VERIFY_VALUE_UTF8_BYTES,
            actual_utf8_bytes: cmp.actual_utf8_bytes,
            actual_utf8_bytes_lower_bound: cmp.actual_utf8_bytes_lower_bound,
            actual_utf16_units: None,
            expected_utf8_bytes: req.expected_utf8_bytes,
            actual_sha256: cmp.actual_sha256,
            expected_sha256: req.expected_sha256.clone(),
            pattern_status: ControlValuePatternStatus {
                value_pattern_hr: Some("0x00000000".to_string()),
                value_get_hr: Some("0x00000000".to_string()),
                ..Default::default()
            },
            diagnostics: diag,
            elapsed_ms: 1,
        })
    }

    fn inspect_control_state(
        &self,
        hwnd: u64,
        req: &InspectControlStateRequest,
    ) -> Result<ControlStateInspection, String> {
        let windows = self.list_windows()?;
        let window = windows
            .into_iter()
            .find(|w| w.hwnd == hwnd)
            .ok_or_else(|| format!("window hwnd {hwnd} not found"))?;
        if window.pid != req.expected_pid {
            return Err(format!(
                "window hwnd {hwnd} pid mismatch: expected {}, actual {}",
                req.expected_pid, window.pid
            ));
        }

        struct MockStateCtrl {
            role: &'static str,
            name: &'static str,
            automation_id: &'static str,
            runtime_id: Option<Vec<i32>>,
            bounds_px: RectPx,
            enabled: bool,
            focused: bool,
            is_offscreen: bool,
            is_password: bool,
            toggle_state: Option<&'static str>,
            is_selected: Option<bool>,
        }
        let controls = vec![
            MockStateCtrl {
                role: "CheckBox",
                name: "Enable Sync",
                automation_id: "sync_chk",
                runtime_id: Some(vec![42, window.hwnd as i32, 10]),
                bounds_px: RectPx { x: 120, y: 310, width: 180, height: 28 },
                enabled: true,
                focused: false,
                is_offscreen: false,
                is_password: false,
                toggle_state: Some("indeterminate"),
                is_selected: None,
            },
            MockStateCtrl {
                role: "RadioButton",
                name: "Option A",
                automation_id: "opt_a",
                runtime_id: Some(vec![42, window.hwnd as i32, 11]),
                bounds_px: RectPx { x: 120, y: 344, width: 140, height: 28 },
                enabled: true,
                focused: false,
                is_offscreen: false,
                is_password: false,
                toggle_state: None,
                is_selected: Some(false),
            },
            MockStateCtrl {
                role: "RadioButton",
                name: "Option B",
                automation_id: "opt_b",
                runtime_id: Some(vec![42, window.hwnd as i32, 12]),
                bounds_px: RectPx { x: 270, y: 344, width: 140, height: 28 },
                enabled: true,
                focused: false,
                is_offscreen: false,
                is_password: false,
                toggle_state: None,
                is_selected: Some(true),
            },
            MockStateCtrl {
                role: "Edit",
                name: "Ask ChatGPT",
                automation_id: "composer",
                runtime_id: Some(vec![42, window.hwnd as i32, 13]),
                bounds_px: RectPx { x: 120, y: 200, width: 500, height: 40 },
                enabled: true,
                focused: true,
                is_offscreen: false,
                is_password: false,
                toggle_state: None,
                is_selected: None,
            },
            MockStateCtrl {
                role: "CheckBox",
                name: "Hidden Option",
                automation_id: "hidden_chk",
                runtime_id: Some(vec![42, window.hwnd as i32, 14]),
                bounds_px: RectPx { x: 120, y: 400, width: 140, height: 28 },
                enabled: true,
                focused: false,
                is_offscreen: true,
                is_password: false,
                toggle_state: Some("off"),
                is_selected: None,
            },
            MockStateCtrl {
                role: "Edit",
                name: "Secret Password",
                automation_id: "pw_box",
                runtime_id: None,
                bounds_px: RectPx { x: 120, y: 260, width: 240, height: 28 },
                enabled: true,
                focused: false,
                is_offscreen: false,
                is_password: true,
                toggle_state: None,
                is_selected: None,
            },
        ];

        let mut diag = UiaResolutionDiagnostics {
            traversal_view: UIA_TRAVERSAL_VIEW.to_string(),
            dpi_awareness: UIA_DPI_AWARENESS.to_string(),
            total_descendants: controls.len(),
            ..Default::default()
        };
        let mut matches: Vec<&MockStateCtrl> = Vec::new();
        for c in &controls {
            if c.role != req.selector.role {
                continue;
            }
            diag.role_matches += 1;
            if c.is_offscreen {
                diag.offscreen_or_hr_skipped += 1;
                continue;
            }
            if is_password_like_control(c.role, c.name, c.is_password) {
                diag.password_or_hr_skipped += 1;
                continue;
            }
            if let Some(ref exp_name) = req.selector.name {
                if c.name != exp_name {
                    continue;
                }
                diag.name_matches += 1;
            }
            if let Some(ref exp_id) = req.selector.automation_id {
                if c.automation_id != exp_id {
                    continue;
                }
                diag.automation_id_matches += 1;
            }
            if let Some(ref exp_b) = req.selector.expected_bounds_px {
                if &c.bounds_px != exp_b {
                    continue;
                }
                diag.bounds_matches += 1;
            }
            if let Some(ref exp_rt) = req.selector.expected_runtime_id {
                if !exp_rt.is_empty() && c.runtime_id.as_deref() != Some(exp_rt.as_slice()) {
                    continue;
                }
            }
            matches.push(c);
        }
        diag.final_matches = matches.len();
        if matches.is_empty() {
            return Err(format!(
                "inspect_control_state found no matching visible non-password control in hwnd {hwnd} ({})",
                diag.compact_summary()
            ));
        }
        if matches.len() > 1 {
            return Err(format!(
                "inspect_control_state matched {} controls in hwnd {hwnd}; refine selector ({})",
                matches.len(),
                diag.compact_summary()
            ));
        }
        let m = matches[0];
        let patterns = ControlPatternStates {
            toggle: TogglePatternState {
                supported: m.toggle_state.is_some(),
                state: m.toggle_state.map(|s| s.to_string()),
                pattern_hr: Some("0x00000000".to_string()),
                state_hr: m.toggle_state.map(|_| "0x00000000".to_string()),
            },
            selection_item: SelectionItemPatternState {
                supported: m.is_selected.is_some(),
                is_selected: m.is_selected,
                pattern_hr: Some("0x00000000".to_string()),
                state_hr: m.is_selected.map(|_| "0x00000000".to_string()),
            },
            expand_collapse: crate::uia::ExpandCollapsePatternState {
                supported: m.role == "ComboBox",
                state: if m.role == "ComboBox" { Some("collapsed".to_string()) } else { None },
                pattern_hr: Some("0x00000000".to_string()),
                state_hr: if m.role == "ComboBox" { Some("0x00000000".to_string()) } else { None },
            },
            scroll: crate::uia::ScrollPatternState {
                supported: m.role == "Document",
                horizontally_scrollable: if m.role == "Document" { Some(false) } else { None },
                vertically_scrollable: if m.role == "Document" { Some(true) } else { None },
                horizontal_scroll_percent: None,
                vertical_scroll_percent: if m.role == "Document" { Some(12.5) } else { None },
                horizontal_view_size: if m.role == "Document" { Some(100.0) } else { None },
                vertical_view_size: if m.role == "Document" { Some(35.0) } else { None },
                pattern_hr: Some("0x00000000".to_string()),
                state_hr: if m.role == "Document" { Some("0x00000000".to_string()) } else { None },
            },
            scroll_item: crate::uia::ScrollItemPatternState {
                supported: m.role == "RadioButton",
                pattern_hr: Some("0x00000000".to_string()),
            },
            range_value: crate::uia::RangeValuePatternState {
                supported: m.role == "Slider",
                value: if m.role == "Slider" { Some(50.0) } else { None },
                minimum: if m.role == "Slider" { Some(0.0) } else { None },
                maximum: if m.role == "Slider" { Some(100.0) } else { None },
                small_change: if m.role == "Slider" { Some(1.0) } else { None },
                large_change: if m.role == "Slider" { Some(10.0) } else { None },
                is_read_only: if m.role == "Slider" { Some(false) } else { None },
                pattern_hr: Some("0x00000000".to_string()),
                state_hr: if m.role == "Slider" { Some("0x00000000".to_string()) } else { None },
            },
                    item_container: crate::uia::ItemContainerPatternState::default(),
            virtualized_item: crate::uia::VirtualizedItemPatternState::default(),
        };
        Ok(ControlStateInspection {
            window,
            element: VerifiedControlElement {
                role: m.role.to_string(),
                name: m.name.to_string(),
                automation_id: m.automation_id.to_string(),
                bounds_px: m.bounds_px.clone(),
                enabled: m.enabled,
                focused: m.focused,
            },
            patterns,
            diagnostics: diag,
            elapsed_ms: 1,
        })
    }
}

/// Deterministic >1,000-char multiline Unicode draft used by mock tests.
pub fn mock_long_unicode_draft() -> String {
    let unit = "Line ? Caf? na?ve ??? ??
";
    unit.repeat(160) // ~5,440 UTF-8 bytes, > 4,000 chars

}