# Windows Read-Only GUI Plugin (`windows_gui_read`) & MCP Image Materialization

## Overview

`windows_gui_read` is the first vertical slice of Windows GUI inspection in Seamless Modular Hub (SMH). Consistent with SMH's relay-only boundary, the plugin performs purely mechanical display/window enumeration and bounded screenshot capture on the local Windows device, while external agents own all visual interpretation and decision-making.

Future mutating GUI operations (mouse clicks/movement, keyboard input, clipboard write/read, window focus/activation) are **strictly separated** into a future, separately consented plugin capability (`windows_gui_input`) and are **not implemented or enabled** in this slice.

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
   - `IntegrationInfo::allows_plugin("windows_gui_read")` requires `"windows_gui_read"` to appear explicitly in the integration's `allowed_plugins` list.
   - Empty or wildcard (`*`) plugin ACLs are rejected for `windows_gui_read` and any `windows_gui_*` / `gui_*` plugin.

## Requester Binding & Active Retention Cleanup

- **Credential-Scoped Requester Binding**: Artifacts staged on `smh-client` are bound to `(plugin, requester_binding)` where `requester_binding = "{integration_name}:{credential_id}"` and `credential_id` is a non-secret 16-hex-character fingerprint of the stored SHA-256 token hash.
  - Revoking an integration token and creating a brand-new integration with the **same name** yields a different `credential_id`, so the recreated credential cannot read artifacts staged by the revoked credential.
  - `read_plugin_image` re-verifies that the exact `credential_id` is still active and non-expired, and re-checks device ACL, plugin ACL, and hub plugin policy before **every** chunk read.
- **Active TTL Pruning & Disconnect Wipe**:
  - `smh-client` invokes `PluginRegistry::prune_expired_artifacts()` on every 200 ms read-timeout tick in `session_io` (default TTL 120 s, configurable via `SMH_ARTIFACT_TTL_SECS`), rather than relying solely on lazy cleanup on the next request.
  - On hub disconnect or session error, `PluginRegistry::clear_artifacts()` immediately purges all staged artifacts from memory and disk.

## Plugin Operations (`windows_gui_read`)

All geometry is reported in **physical pixels** (`coordinate_space: "physical_pixels"`) using Per-Monitor V2 DPI awareness on Windows (`SetProcessDpiAwarenessContext`, `GetDpiForMonitor`, `GetDpiForWindow`). Non-Windows hosts return a clear `"unsupported platform: windows_gui_read requires Windows"` error unless `SMH_WINDOWS_GUI_MOCK=1` is set for synthetic testing.

- `list_displays`: Enumerates attached monitors with `id`, `name`, `is_primary`, `bounds_px`, `work_area_px`, `dpi_x`, `dpi_y`, and `scale_factor`.
- `list_windows`: Enumerates top-level visible windows (optional `include_minimized: bool`, default `false`) with `hwnd`, `title`, `class_name`, `pid`, `bounds_px`, `is_minimized`, `display_id`, `dpi`, and `scale_factor`.
- `capture_screen`: Captures an explicit target (`target_type: "display"` with `display_id`, or `target_type: "window"` with `hwnd`) and stages the encoded image via the STEP-04 artifact pipeline (`smh_artifact_stage`).
  - Parameters: `format` (`"png"` default or `"jpeg"`), `quality` (`1..=100`, default `80` for JPEG), `max_width` / `max_height` (`1..=4096`), `max_bytes` (default `2 MiB`, hard ceiling `8 MiB`).
  - Minimized windows, unknown `display_id`/`hwnd`, invalid `format`, missing `target_type`, and over-budget captures fail cleanly with descriptive errors.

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
- **Win32 GDI Capture Limitations**: The Windows backend compiles cleanly on Windows and uses GDI `BitBlt` (`SRCCOPY | CAPTUREBLT`) and `PrintWindow` (`PW_RENDERFULLCONTENT`). Live desktop capture has intentionally NOT been executed in this step. Known Win32 GDI limitations to verify in operator-gated testing include:
  - DRM-protected / `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` windows and elevated (UAC) windows from a non-elevated client may render black or fail capture.
  - Some hardware-accelerated / Exclusive Fullscreen DirectX/Vulkan surfaces may require a future DXGI Desktop Duplication (`IDXGIOutputDuplication`) backend.
- **PNG Compression Ratio**: The zero-dependency PNG encoder uses stored deflate blocks (uncompressed zlib), so high-resolution PNG captures can exceed `2 MiB` unless `max_width`/`max_height` downscaling or `format: "jpeg"` is used.
- **Audit Redaction**: Audit logs record operation, device, integration, plugin, and byte/chunk counts only—never raw image bytes or base64 payloads.
