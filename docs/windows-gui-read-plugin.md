# Windows Read-Only GUI Plugin (`windows_gui_read`) & MCP Image Materialization

## Overview

`windows_gui_read` is the first vertical slice of Windows GUI inspection in Seamless Modular Hub (SMH). Consistent with SMH's relay-only boundary, the plugin performs purely mechanical display/window enumeration and bounded screenshot capture on the local Windows device, while external agents own all visual interpretation and decision-making.

Mutating GUI operations (mouse clicks/movement/drag, keyboard input, desktop-scoped clipboard read/write, window focus/activation, and UIA actions) are **strictly separated** into the default-disabled, separately consented plugin [`windows_gui_input`](windows-gui-input-plugin.md). Enabling `windows_gui_read` never grants `windows_gui_input`.

## Permission Contract (Triple-Layer Explicit Opt-In)

Because screen capture can expose sensitive on-screen content, `windows_gui_read` (and any future `windows_gui_*` / `gui_*` plugin) enforces **default-deny across all three authorization layers**. Legacy wildcard grants (`allowed_plugins = *` or empty list) **never** authorize GUI capture:

1. **Local Device Opt-In (`smh-client`)**:
   - `plugins/windows-gui-read/plugin.json` sets `"default_enabled": false`.
   - Default-disabled plugins are not spawned during startup discovery and reject all calls until the local operator explicitly passes `--enable-plugin windows_gui_read` (or `SMH_ENABLE_PLUGINS=windows_gui_read`).
   - `--disable-plugin windows_gui_read` always overrides `--enable-plugin`.
2. **Hub Policy Opt-In (`smh-server`)**:
   - `dashboard::plugins::requires_explicit_opt_in("windows_gui_read")` defaults `desired_enabled` to `false` when no DB override exists.
   - An operator must explicitly enable `windows_gui_read` for the target device via `/plugins/toggle` in the hub dashboard.
3. **Integration / OAuth ACL Opt-In (`smh-server`)**:
   - Both `allowed_devices` AND `allowed_plugins` must explicitly list the target device ID and `"windows_gui_read"` (enforced consistently across `call_plugin_tool`, `read_plugin_artifact`, and every chunk of `read_plugin_image`).
   - Legacy empty/wildcard (`*`) device OR plugin ACLs are rejected for `windows_gui_read` and any `windows_gui_*` / `gui_*` plugin, while legacy non-GUI plugins retain existing wildcard behavior.

## Requester Binding & Active Retention Cleanup

- **Credential-Scoped Requester Binding**: Artifacts staged on `smh-client` are bound to `(plugin, requester_binding)` where `requester_binding = "{integration_name}:{credential_id}"` and `credential_id` is a non-secret 16-hex-character fingerprint of the stored SHA-256 token hash.
  - Revoking an integration token and creating a brand-new integration with the **same name** yields a different `credential_id`, so the recreated credential cannot read artifacts staged by the revoked credential.
  - `read_plugin_image` re-verifies that the exact `credential_id` is still active and non-expired, and re-checks device ACL, plugin ACL, and hub plugin policy before **every** chunk read.
- **Active Idle Pruning & Disconnect Wipe**:
  - Default artifact expiration TTL is **300 s** (5 minutes, defined by `DEFAULT_ARTIFACT_TTL_SECS = 300`, configurable via `SMH_ARTIFACT_TTL_SECS`).
  - While connected to the hub, `smh-client`'s `session_io` loop calls `PluginRegistry::prune_expired_artifacts()` on every 200 ms socket read-timeout tick during idle periods (in addition to lazy pruning on artifact stage/read).
  - On hub disconnect or session error, `PluginRegistry::clear_artifacts()` immediately purges all staged artifacts from memory and disk.

## Plugin Operations (`windows_gui_read`)

All geometry is reported in **physical pixels** (`coordinate_space: "physical_pixels"`) using Per-Monitor V2 DPI awareness on Windows (`SetProcessDpiAwarenessContext`, `GetDpiForMonitor`, `GetDpiForWindow`). Non-Windows hosts return a clear `"unsupported platform: windows_gui_read requires Windows"` error unless `SMH_WINDOWS_GUI_MOCK=1` is set for synthetic testing.

- `list_displays`: Enumerates attached monitors with `id`, `name`, `is_primary`, `bounds_px`, `work_area_px`, `dpi_x`, `dpi_y`, and `scale_factor`.
- `list_windows`: Enumerates top-level visible windows (optional `include_minimized: bool`, default `false`) with `hwnd`, `title`, `class_name`, `pid`, `bounds_px`, `is_minimized`, `display_id`, `dpi`, and `scale_factor`.
- `capture_screen`: Captures an explicit target (`target_type: "display"` with `display_id`, or `target_type: "window"` with `hwnd`) and stages the encoded image via the STEP-04 artifact pipeline (`smh_artifact_stage`).
  - Parameters: `format` (`"png"` default or `"jpeg"`), `quality` (`1..=100`, default `80` for JPEG), `max_width` / `max_height` (`1..=4096`), `max_bytes` (default `2 MiB`, hard ceiling `8 MiB`).
  - **Pre-Allocation Raw Capture Bounds**: Checked arithmetic enforces `<= 8,192 px` per side, `<= 33,554,432` total pixels (covers up to 8K `7680x4320`), `<= 128 MiB` raw BGRA readback, and `<= 96 MiB` raw RGB intermediate BEFORE allocating any GDI bitmap or pixel buffer.
  - **Capture Backends (`capture_backend`)**: Defaults to `'gdi'`; also accepts `'gdi_dib_section'`, `'wgc'` (requires `gpu-capture` feature on Windows), and `'dxgi'` (display-only, requires `gpu-capture`). The alias `'backend'` is rejected.
  - **Fail-Closed Window Capture**: Hidden (`!IsWindowVisible`), minimized (`IsIconic`), invalid, or non-positive-dimension windows are rejected. GDI window capture uses `PrintWindow(PW_RENDERFULLCONTENT)` exclusively and **fails closed** if `PrintWindow` returns false—it never falls back to desktop `BitBlt` over the window rectangle (which could silently capture unrelated occluding windows). Display capture uses `BitBlt` (`SRCCOPY | CAPTUREBLT`) under GDI or `wgc`/`dxgi` when compiled and explicitly requested.

## Bounded MCP Image Materialization (`read_plugin_image`)

`read_plugin_image` fetches a requester-bound staged artifact over the existing 32 KiB chunked RPC path, verifies integrity and MIME/magic bytes, and returns a standard MCP `image` content block (`{ "type": "image", "data": "<base64>", "mimeType": "<mime>" }`) plus a compact metadata `text` block. The lower-level `read_plugin_artifact` chunk API is retained unchanged for non-image or > 2 MiB binary consumers.

| Limit / Check | Value / Behavior |
|---|---|
| Max materialized raw image size | `2 MiB` (`2,097,152` bytes -> ~`2.67 MiB` base64 JSON response) |
| Max RPC chunks per materialization | `64` chunks (`32 KiB` per chunk) |
| Allowed MIME types | `image/png`, `image/jpeg`, `image/webp` only |
| Magic-byte validation | Strict header/trailer check matching declared MIME; fails closed on mismatch |
| Integrity checks | Strict RFC 4648 base64 decode, per-chunk SHA-256, contiguous offset check, whole-artifact SHA-256 and exact `total_bytes` check |
| Per-chunk authorization | Re-verifies active `credential_id`, device ACL, plugin ACL, and hub plugin policy on every chunk |

## Platform Compatibility & Unresolved Risks

- **MCP Host Image Rendering (Unverified in Live Staging)**: Local synthetic tests verify that `read_plugin_image` emits standards-compliant MCP `image` content blocks (`type: "image"`, `mimeType`, base64 `data`). **Whether ChatGPT, Gemini, or other external MCP hosts render these image blocks inline has NOT yet been verified** and must be validated in an operator-gated staging session.
- **Win32 GDI Capture Limitations**: The Windows backend compiles cleanly on Windows and uses GDI `BitBlt` (`SRCCOPY | CAPTUREBLT`) for explicit display targets and `PrintWindow` (`PW_RENDERFULLCONTENT`) for explicit window targets (with no desktop `BitBlt` fallback). Live desktop capture has intentionally NOT been executed in this step. Known Win32 GDI limitations to verify in operator-gated testing include:
  - DRM-protected / `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` windows and elevated (UAC) windows from a non-elevated client fail `PrintWindow` or render black; SMH intentionally does not attempt to bypass OS capture protections.
  - Some hardware-accelerated / Exclusive Fullscreen DirectX/Vulkan surfaces may fail `PrintWindow` or render blank and may require a future DXGI Desktop Duplication (`IDXGIOutputDuplication`) backend.
- **Image Encoders (`codec.rs`)**: PNG encoding uses the pure-Rust `png` crate (`image-rs/image-png`, `MIT OR Apache-2.0`) with adaptive row filtering and DEFLATE compression. JPEG encoding uses `jpeg-encoder` (`(MIT OR Apache-2.0) AND IJG`) with 4:2:0 chroma subsampling, optimized Huffman tables, and optional AVX2 SIMD. High-resolution captures can still exceed `2 MiB` depending on image entropy; use `max_width`/`max_height` downscaling or `format: "jpeg"` (`quality` `1..=100`; element/OCR passthrough also accepts `jpeg_quality`) when needed.
- **Audit Redaction**: Audit logs record operation, device, integration, plugin, and byte/chunk counts only—never raw image bytes or base64 payloads.

## Complete Operation Table (12 Operations)

| Operation | Category | Summary |
|---|---|---|
| `list_displays` | Geometry | Enumerates attached monitors in physical pixels (Per-Monitor V2 DPI). |
| `list_windows` | Geometry | Enumerates top-level visible windows (`include_minimized` optional). |
| `capture_screen` | Capture | Explicit display or window (`PrintWindow` only; no desktop `BitBlt` fallback) capture staged as artifact. |
| `inspect_window_text` | UIA Read | Bounded UIA text tree read with password redaction (`format: "compact"`, `max_nodes`, `max_text_chars`, `expected_pid`). |
| `verify_control_value` | UIA Read | Exact value or `expected_sha256` verification without echoing raw text; oversized values return `truncated: true`, `exact_match: false`. |
| `inspect_control_state` | UIA Read | Pattern-state inspection (`toggle`, `selection_item`, `expand_collapse`, `scroll`, `scroll_item`, `range_value`). |
| `find_element` | UIA Element | Unique/ambiguous/not-found/incomplete resolution; optional `use_cache: true` and `include_ref: true` (`snap_*` refs). |
| `capture_element` | UIA Element | Window-only element crop capture via selector or `element_ref` (no desktop fallback). |
| `wait_for_ui_state` | UIA Polling | Bounded polling (`timeout_ms`, `interval_ms`, `max_attempts`). Returns structured `status: "target_invalid"`, `matched: false` on PID change. |
| `list_ocr_languages` | OCR | Lists installed OCR languages on the host. |
| `ocr_read` | OCR | Bounded OCR read for explicit window targets (desktop OCR is rejected). |
| `list_capture_backends` | Diagnostics | Reports host availability and caveats for `gdi`, `gdi_dib_section`, `wgc`, and `dxgi` (`request_parameter: "capture_backend"`; rejects alias `"backend"`). |

## Deadlines, Loopback Isolation, Attribution & Evidence Limits

- **Deadline Hierarchy (Staging Launcher):** The development launcher sets the client plugin timeout to 35,000 ms for GUI-only sessions or 50,000 ms with -Terminal; configure the isolated hub separately with SMH_RPC_TIMEOUT_MS=40000 or 55000 respectively. The maximum guarded_batch budget is 30,000 ms. Server idle timeout is 60,000 ms. Explicit shorter plugin timeouts require proportionately shorter operation deadlines. For terminal mode, request run_command <=45,000 ms at the default 50,000 ms plugin timeout to leave completion/reap margin; use start_job for longer operations. Do not confuse these settings with unchanged standalone defaults (hub 5,000 ms; client 15,000 ms).
- **Loopback Binding:** `SMH_DASHBOARD_ADDR` binds IPv4 loopback `127.0.0.1` only (default `127.0.0.1:8787`; `127.0.0.1:0` emits `DASHBOARD_LISTENING <addr>`). Non-loopback `--mcp-listen` requires both `--allow-remote` and `--public-origin`.
- **Attribution:** JPEG encoding uses `jpeg-encoder` (IJG).
- **Mock Flags & Evidence Limits:** Use `SMH_WINDOWS_GUI_MOCK=1`. All harness flags (`--include-extended-read-smoke`, `--include-uia-read-e2e`, `--check-only`) default OFF with strict `allow_abbrev=False`. Passing mock E2E runs verify `mock_synthetic`, **not** live native capture or external MCP host inline image rendering. In `mock.rs`, `inspect_window_text` defines `Button "Send"` while `inspect_control_state` defines 6 hardcoded controls (`Enable Sync`, `Option A`, `Option B`, `Ask ChatGPT`, `Hidden Option`, `Secret Password`); real Win32 UIA walks a single unified tree.
