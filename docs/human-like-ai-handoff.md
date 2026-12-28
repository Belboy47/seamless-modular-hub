# Provider-Neutral Human-Like AI Handoff Guide (Windows Desktop)

This guide documents how an external AI agent uses existing SMH Windows GUI and clipboard primitives to hand off a message to another AI application on the user's Windows desktop—acting like a normal user who copies a composed message, focuses the right conversation, pastes, verifies, submits once, and stops.

## Absolute Architectural Rule

**SMH is strictly a passive connectivity and tool layer.**

- SMH **never** reasons, composes messages, selects AI recipients or conversations, interprets UI content, or stores semantic conversation context.
- SMH **never** runs a background clipboard monitor, UI watcher, polling loop, auto-paster, or handoff scheduler.
- Real AI turns decide what to send, verify UI evidence before every mutating step, and decide when to stop.

## Prerequisites & Local Desktop Consent

1. The local operator starts a Desktop-scoped staging session using the existing launcher:
   ```powershell
   .\scripts\start-stage-gui-input-session.ps1 -Desktop -Terminal
   ```
   and types `YES-CONSENT` at the local prompt covering interactive desktop capture, input, and explicit clipboard operations (`SMH_GUI_INPUT_SCOPE=desktop`, `SMH_GUI_INPUT_CONSENT=1`, `SMH_GUI_INPUT_ALLOW_NATIVE=1`).
2. Local operator controls remain active throughout the session:
   - Extend lease without restarting: `.\scripts\start-stage-gui-input-session.ps1 -Renew`
   - Immediate halt: `.\scripts\start-stage-gui-input-session.ps1 -Stop` (or `Ctrl+C` in the launcher console)
3. The calling integration's ACL must explicitly authorize the target device, `windows_gui_read`, and `windows_gui_input`.

## Clipboard & Payload Limits

- **`set_clipboard_text`** writes exact UTF-8 text to the Windows clipboard as `CF_UNICODETEXT` (NUL-terminated UTF-16) using an owned hidden message-only `HWND` (`HWND_MESSAGE`) and pre-allocated movable global memory (`GMEM_MOVEABLE`) so allocation failures never disturb the existing clipboard.
- **Maximum payload:** `32 KiB` (`32,768` UTF-8 bytes; advertised in `session_status` as `bounds.max_clipboard_bytes`), keeping payloads safely within SMH's `64 KiB` (`65,536`-byte) client/hub RPC frame after JSON escaping and envelope overhead.
- **Exact content & privacy:** Preserves Unicode (including surrogate-pair emoji and RTL/CJK text) and multiline (`\n`, `\r\n`) formatting verbatim; rejects embedded NUL (`\0`) characters; never logs or echoes clipboard text in responses or error messages.
- **`get_clipboard_text`** (optional deliberate authorized read) enforces the same `32 KiB` UTF-8 cap plus a `48,000`-byte JSON-encoded ceiling. Both clipboard operations require `Desktop` scope and a valid unexpired local native session.

## Step-by-Step Human-Like Handoff Procedure (UIA-First, Screenshot Fallback)

Prefer **`windows_gui_read/inspect_window_text`** (read-only Windows UI Automation) for verifying target state, draft content, and submission in a single compact JSON call—avoiding multi-chunk screenshot transfers. Fall back to `windows_gui_read/capture_screen` only if UIA is unavailable, remains shallow after one retry, or is visually ambiguous.

1. **Verify session readiness:** Call `windows_gui_input/session_status` and confirm `scope == "desktop"`, `native_session_valid == true`, `stop_engaged == false`, and sufficient `remaining_secs`.
2. **Rediscover target window fresh:** Call `windows_gui_read/list_windows` to obtain the current `hwnd`, `pid`, `title`, and physical `bounds_px` of the target AI application. Never rely on stale HWNDs or cached coordinates from earlier turns.
3. **Verify destination via UIA before any input:** Call `windows_gui_read/inspect_window_text` (`hwnd`, `expected_pid`).
   - *Shallow-tree retry (Chromium/Electron):* If the first UIA query returns only a shallow chrome tree (e.g., `<= 20` descendants with no document/composer), issue **one** fresh `inspect_window_text` retry to allow lazy accessibility initialization. If still shallow or ambiguous, fall back to `capture_screen`.
   - Confirm all four preconditions before any input:
     - The intended AI application and exact target conversation title/context match.
     - The receiving AI is **idle** (no active `Stop` / `Stop response` button; not streaming).
     - The message composer (`Edit` control) is **empty** and its physical `bounds_px` are verified.
     - No duplicate of the message being sent already appears in recent visible text.
   - *Fail closed:* If any precondition is not verified, stop and report without pasting or polling.
4. **Place message on the Windows clipboard:** Compose the message internally, then call `windows_gui_input/set_clipboard_text` with the exact Unicode/multiline text (do not type long messages character by character with `type_text`).
5. **Focus window, focus composer, and paste (ALWAYS target-fenced):**
   - **Required target fencing on individual input calls:** Pass nested `"target": { "hwnd": <hwnd>, "expected_pid": <pid> }` on every `mouse_click` and `key_press` (and `"coordinate_mode": "screen_physical"` on `mouse_click` when passing physical screen coordinates from UIA `bounds_px`, since targeted pointer calls default to `"window_relative"`). When `target` is supplied, SMH verifies `GetForegroundWindow() == hwnd`, PID/title/class/bounds identity, and `WindowFromPoint` hit-target immediately before dispatching input—failing closed if focus shifted rather than silently sending input to another window.
   - **Preferred single-RPC mechanical batch (`windows_gui_input/input_batch`):** To minimize the shared-desktop focus-race window and turn latency, callers may bundle the explicit mechanical paste sequence (`set_clipboard_text`, `focus_window`, `mouse_click`, `key_press` `Ctrl+V`) in one `input_batch` call with top-level `"target": { "hwnd": <hwnd>, "expected_pid": <pid> }`.
     - `input_batch` verifies consent, target identity, foreground ownership, and pointer hit-test before each mutating step, reports exact `completed_steps` and failure details on abort, and **never** auto-refocuses, retries, or blocks human input.
     - `input_batch` **structurally enforces paste-phase shape** upfront before mutating anything: any paste step (`Ctrl+V` / `Shift+Insert`) must be the **final step** (blocking trailing clicks such as arbitrary Send button clicks as well as trailing keys), clipboard/paste cannot be combined with `enter`/`return`/`kp_enter`, and at most one `focus_window` step is allowed (never after `mouse_click` or `key_press`, preventing mid-sequence re-focus).
     - **Structural vs. per-step validation:** Step count (`1..=6`), allowed ops, `delay_ms <= 200`, target conflicts, paste-is-last, and no-refocus rules are validated upfront before step 0 runs. Per-step argument bounds (`mouse_click` coordinates/button, `key_press` key/blocked-shortcut, clipboard UTF-8/UTF-16 limits) and live runtime checks (consent, foreground ownership, `WindowFromPoint`) run immediately before each step; on failure, `input_batch` aborts immediately with truthful `completed: false`, `completed_steps`, `failed_step_index`, `failed_op`, and `error`.
   - **Fallback individual calls (if `input_batch` is not yet reloaded):** Call `set_clipboard_text`, `focus_window` (`hwnd`, `expected_pid`), `mouse_click` (`target`, `coordinate_mode: "screen_physical"`, `button: "left"`, `x`, `y`), and `key_press` (`target`, `key: "v"`, `modifiers: ["ctrl"]`).
6. **Verify the pasted draft (UIA-first, opt-in `format: "compact"`):** Call `windows_gui_read/inspect_window_text` (`hwnd`, `expected_pid`, `format: "compact"`)—or `capture_screen` if UIA was unavailable—and confirm the intended text appears in the composer (and `Send` is enabled) before submitting.
7. **Submit once via normal UI (target-fenced):** Send the message once using `windows_gui_input/key_press` (`target: { hwnd, expected_pid }`, `key: "enter"`) or a single target-fenced `mouse_click` on the verified `Send` button bounds.

8. **Verify actual submission once (no polling):** Call `windows_gui_read/inspect_window_text` (`hwnd`, `expected_pid`)—or `capture_screen` fallback—and confirm the submitted message appears in visible conversation text and the composer is cleared (or the receiving AI has begun responding).
9. **End the sender turn immediately:** Stop all further tool calls and end the turn. Do not poll for the receiving AI's reply, loop, or schedule follow-up checks.

## Shared-Desktop Concurrency Limitations (Win32 `SendInput`)

- On a shared interactive Windows desktop, Win32 `SendInput` injects into the global input stream targeting whichever window currently holds foreground focus, and `SetForegroundWindow` is intentionally restricted by Windows when the user is actively interacting with another window.
- Pre-dispatch foreground and hit-target checks (`GetForegroundWindow`, `WindowFromPoint`) are **non-atomic (TOCTOU)** and therefore **cannot guarantee zero race** against simultaneous human mouse/keyboard activity or sudden popup windows.
- SMH never blocks or hooks human input and never auto-refocuses on focus loss; if focus changes, it fails closed and reports partial completion so the calling AI stops cleanly.
- For zero human-input contention, run the automation in a **separate logged-in unlocked Windows session or dedicated VM** rather than a shared interactive desktop.

## Screenshot Fallback & Gemini MCP Image-Materialization Workaround

When `inspect_window_text` cannot inspect a custom-drawn window or remains ambiguous after one retry, fall back to `windows_gui_read/capture_screen` (`target_type: "window"`, `hwnd`, `format: "jpeg"`).

Some MCP client bridges (including Gemini's MCP connector) strip or omit `ImageContent` from `read_plugin_image` (returning only text metadata) and may sniff `image/jpeg` magic bytes (`FF D8`) when `read_plugin_artifact` starts at `offset: 0`, causing the bridge to reject the JSON wrapper as a malformed image.

Supported screenshot fallback using only standard `read_plugin_artifact`:
1. Capture the target window at a compact resolution (e.g., `format: "jpeg"`, `max_width: 480`–`800`, `quality: 45`–`60`).
2. Read the first 2 bytes separately (`offset: 0`, `max_bytes: 2` -> base64 `"/9g="`), which bypasses the bridge's JPEG magic sniffer.
3. Read the remaining bytes starting at `offset: 2` in bounded chunks until `eof: true`.
4. Verify each chunk's `chunk_sha256` and the reconstructed file's full `artifact_sha256` in the AI's private sandbox, then inspect the reconstructed JPEG using the AI's native image viewer before issuing any GUI input.

## Optional Control-Directed UIA Actions (`uia_set_value` & `uia_invoke`)

- Strictly gated under `windows_gui_input` (same consent, expiry, stop-file, and ACL; never exposed in read-only `windows_gui_read`).
- **`uia_set_value`**: Resolves a single unambiguous visible non-password control (`target: { hwnd, expected_pid }` + `selector: { role, name?, automation_id?, expected_bounds_px? }`), checks `IsEnabled` and `ValuePattern.IsReadOnly == false`, writes bounded UTF-8 text (`<= 32 KiB`), and immediately reads back `get_CurrentValue()` to report `verified_value_matches` (without logging raw text). Never auto-focuses, retries, or falls back.
- **`uia_invoke`**: Separate operation that invokes a single unambiguous visible enabled control supporting `InvokePattern`. Never bundled with writes.
- **Provider caveat:** Native Win32/WinForms/WPF controls typically support background `ValuePattern.SetValue` and `InvokePattern.Invoke` without taking foreground focus, whereas Chromium/Electron `contenteditable` controls may advertise `ValuePattern` while still dropping/reformatting writes or pulling focus. Callers must check `verified_value_matches` and independently verify state before invoking submit.
- **Synchronous COM timeout & residual race:** Cooperative `timeout_ms` checks run between descendant steps and before mutation, but an in-flight cross-process COM call (`FindAll`, `SetValue`, `Invoke`) is synchronous and cannot be preemptively aborted mid-RPC. A fresh consent/window-identity re-check runs immediately before `SetValue`/`Invoke`, leaving only a narrow residual TOCTOU window; on timeout or transport error, delivery state is unknown and callers must verify independently without blind retries.

## Screenshot Fallback Optimization (`capture_screen` `crop_rect_px`)

- When UIA is insufficient and a screenshot fallback is needed, pass optional explicit **`crop_rect_px: { x, y, width, height }`** (physical screen coordinates) to `windows_gui_read/capture_screen`.
- Cropping runs on the raw RGB buffer **before** downscaling and PNG/JPEG encoding, preserving window-only capture (`PrintWindow`, never falling back to desktop capture) and failing closed on invalid or out-of-target rectangles (no silent clamping).
- The response includes `crop_rect_px`, `source_bounds_px`, `source_width_px`/`source_height_px`, `encoded_width_px`/`encoded_height_px`, and `coordinate_mapping` (`origin_screen_px`, `scale_x`, `scale_y`) for exact screen-coordinate translation across negative monitor origins and mixed-DPI displays.
- **Gemini private image delivery constraint:** Gemini Web's Custom MCP connector currently drops MCP `ImageContent` (`type: "image"`) blocks before reaching the model, so Gemini relies on bounded `read_plugin_artifact` (32 KiB raw per chunk) + local sandbox decode. Cropping to a composer or header region reduces fallback JPEG artifacts from multiple chunks to typically **1 chunk** without external hosting.
- **Adopted pure-Rust codecs (`windows_gui_read/src/codec.rs`):** Encoding delegates to `jpeg-encoder` (`vstroebel/jpeg-encoder`, `(MIT OR Apache-2.0) AND IJG`, 4:2:0 subsampling + optimized Huffman + optional AVX2 SIMD, zero runtime dependencies) and `png` (`image-rs/image-png`, `MIT OR Apache-2.0`, adaptive row filters + DEFLATE compression). On representative 1920x1080 desktop UI frames, compressed PNG drops from ~6.2 MB (190 chunks) to ~13.5 KB (1 chunk, lossless) and JPEG encode speeds up ~3.5-3.8x with ~15-35% smaller output, while keeping SMH's `PrintWindow` isolation, crop/downscale geometry, and direct Win32/COM FFI unchanged.
- **Reader/Writer UIA & Foreground Alignment:** Both `windows_gui_read` and `windows_gui_input` now enable Per-Monitor DPI Awareness V2 (`DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2`), use `FindAll(TreeScope_Descendants, TrueCondition)`, and fail closed on `get_CurrentIsOffscreen` / `get_CurrentIsPassword` HRESULT errors. `focus_window` verifies `GetForegroundWindow() == hwnd` after `SetForegroundWindow` (never accepting a nonzero return alone, no force-focus bypasses) and reports `foreground_before_hwnd` / `foreground_after_hwnd`. `uia_set_value` distinguishes `immediate_readback_matches` (`same_com_element_immediate`) from independent fresh verification (`windows_gui_read/inspect_window_text`) and emits bounded non-sensitive diagnostics on mismatch.
- **JPEG 4:2:0 vs 4:4:4 vs Lossless PNG Tradeoff:** For desktop UI/text screenshots, compressed lossless `png` (`image-rs/image-png`, Balanced + Adaptive) delivers crisp 1-pixel text fidelity and typically compresses to **1 chunk** (~13.5 KB full 1080p UI, ~1 KB cropped composer), making PNG preferable for UI text; `jpeg-encoder` (`4:2:0` + optimized Huffman) is best for photo/video-heavy windows where PNG balloons, trading slight chroma softening on colored 1 px text for ~15?35% smaller JPEGs vs `4:4:4`.

## Read-Only Exact Control Value Verification (`windows_gui_read/verify_control_value`)

- `inspect_window_text` intentionally caps each node's value at `HARD_MAX_TEXT_CHARS = 1,000` characters to keep full-window tree dumps compact, which prevents byte-exact verification of longer drafts.
- For exact verification of a single control (up to **32 KiB UTF-8**), call **`windows_gui_read/verify_control_value`** with:
  - Exact target identity: `target: { hwnd, expected_pid }` (or top-level `hwnd` + `expected_pid`), subject to the same Per-Monitor DPI V2 awareness and single-window scope fence.
  - Unambiguous selector: `selector: { role, name?, automation_id?, expected_bounds_px? }` (must match exactly 1 visible non-password control; fails closed on `get_CurrentIsOffscreen` / `get_CurrentIsPassword` HRESULT errors and password-like controls).
  - Caller expectation: `expected_value` (UTF-8 string `<= 32,768` bytes) and/or `expected_sha256` (64-hex SHA-256 digest; computed using RustCrypto `sha2`, `MIT OR Apache-2.0`).
- **Read path & truncation safety:** Performs a fresh COM UIA resolution, reads `IUIAutomationValuePattern::get_CurrentValue` first and falls back to `IUIAutomationTextPattern::get_DocumentRange` -> `IUIAutomationTextRange::GetText(32_769)` when `ValuePattern` is unsupported, fails, or returns empty. If the actual value exceeds 32 KiB UTF-8 (or `GetText` hits the bounded ceiling), `truncated: true` is returned and `exact_match` / `normalized_lf_match` are **always `false`** (truncation never matches).
- **Privacy & separation of concerns:** Returns only `value_source`, byte sizes (`actual_utf8_bytes`, `expected_utf8_bytes`), SHA-256 digests (`actual_sha256`, `expected_sha256`), `exact_match`, `normalized_lf_match`, `truncated`, `pattern_status` HRESULTs, element metadata, bounded non-sensitive diagnostics, and `elapsed_ms` ? **never raw control text by default**, and never writes, submits, polls, or runs reasoning inside SMH.
- **Honest Electron/Chromium foreground caveat:** Although `windows_gui_input/uia_set_value` never calls `SetForegroundWindow` or any forced-focus workaround, live verification on Electron/Chromium apps (e.g., ChatGPT Desktop) showed the target provider itself can pull foreground to its window (`foreground_changed: true`) during `ValuePattern.SetValue` and return stale immediate readback on the same COM element. Do not claim silent/background-only writes on Electron; verify the full draft independently via `verify_control_value` (or `inspect_window_text` for short drafts) before issuing a separate `uia_invoke`.

- **Explicit JPEG Chroma Subsampling (`jpeg_subsampling`) & Stage Timing Metadata:** `windows_gui_read/capture_screen` supports optional `jpeg_subsampling: "420"` (default, backwards-compatible, smallest size for photo/video windows) or `"444"` (higher chroma fidelity for colored UI/charts when JPEG is required; rejected when `format: "png"`). Prefer lossless `png` for crisp 1 px UI text, `jpeg` `444` when color fidelity matters without PNG size, and `jpeg` `420` for smallest payloads. Every `capture_screen` response also reports `timings_ms` (`capture_ms`, `crop_ms`, `downscale_ms`, `encode_ms`, `total_ms`), `artifact_chunk_bytes` (`32768`), and `estimated_artifact_chunks`.
- **Strict UTF-16 & Pre-Allocation Cap (`verify_control_value`):** `verify_control_value` checks `SysStringLen(bstr)` against `MAX_VERIFY_VALUE_UTF8_BYTES` (`32,768`) before allocating a Rust `String` and decodes with strict `String::from_utf16` (failing closed on unpaired UTF-16 surrogates instead of lossy `U+FFFD` replacement).

## Optional UIA Non-Interference Preflight & Windows Concurrency Limits

- **Why true concurrent physical input requires an isolated Windows session or VM:** On an interactive Windows desktop (`WinSta0\Default`), Windows maintains a single active input desktop (`OpenInputDesktop`), a single foreground window (`GetForegroundWindow`), and a single shared input queue (`SendInput`). Neither Win32 nor higher-level wrappers like `pywinauto` can reliably keep arbitrary apps (especially Chromium/Electron) from reacting to focus or sharing the desktop input stream; true concurrent human + automated GUI work requires a separate unlocked Windows session or dedicated VM (never set up automatically without operator consent).
- **Read-only foreground & idle status (`windows_gui_input/session_status`):** `session_status` exposes `foreground_and_idle` (`foreground_hwnd`, `foreground_pid`, `session_idle_ms`, `idle_source`, `idle_includes_injected_input: true`, `idle_non_atomic_hint: true`).
- **Optional UIA non-interference preflight (`uia_set_value`, `uia_invoke`):** Callers may opt in to `require_target_foreground: true` and/or `min_session_idle_ms` (`1..=600_000`) either top-level OR nested under `preflight: { ... }` (never both; unknown keys inside `preflight`, non-object `preflight`, or invalid types/bounds are rejected explicitly so guards are never silently ignored). Defaults are unchanged (`false` / omitted). When enabled, SMH checks both before UIA traversal (`stage: "preflight"`) and immediately before mutation (`stage: "pre_mutation_recheck"`), returning a structured denial (`denied: true`, `mutated: false`, `denial: { reason, stage, foreground_hwnd, session_idle_ms, ... }`) without hooks, keylogging, forced focus, window restore, input blocking, waits, or retries.
- **Honest `GetLastInputInfo` limitations:** `GetLastInputInfo` is session-wide, includes programmatically injected input (`SendInput`), relies on 32-bit `GetTickCount()` ticks that Microsoft documents as non-monotonic (raw-input vs. desktop thread timing gaps or `SendInput`-supplied ticks); wrapping subtraction conservatively returns `session_idle_ms: null` (unknown -> fails closed as `session_idle_unavailable`) whenever the delta exceeds `0x7FFF_FFFF` ms (~24.855 days) so future/ambiguous ticks can never look like huge idle time, and remains a non-atomic hint with no waiting or background monitoring?never a physical-only or race-free lock.
- **Truncated verifier metadata (`verify_control_value`):** When a control value is capped before UTF-8 allocation or truncated by the provider, `actual_utf8_bytes` is `null` (unknown) and `actual_utf16_units` / `actual_utf8_bytes_lower_bound` are reported separately rather than labeling UTF-16 code units as UTF-8 bytes.


## UIA TogglePattern & SelectionItemPattern Support

Both `windows_gui_read` and `windows_gui_input` share the internal zero-dependency `smh-windows-uia-patterns` crate (`crates/windows-uia-patterns`) for `IUIAutomationTogglePattern` (`UIA_TogglePatternId = 10015`) and `IUIAutomationSelectionItemPattern` (`UIA_SelectionItemPatternId = 10010`) COM FFI, avoiding duplicated unsafe vtables/GUIDs while keeping `--offline` builds intact.

- **Read-only inspection (`windows_gui_read`)**:
  - `inspect_control_state`: Target-fenced (`target: { hwnd, expected_pid }` + unique `selector`) read-only inspection returning `supports_toggle`, `toggle_state` (`off` | `on` | `indeterminate` | `unknown`), `supports_selection_item`, `is_selected`, and control metadata. Fails closed on password, offscreen, ambiguous, or stale targets.
  - `inspect_window_text`: Optional `include_control_states: true` (default `false`, zero extra COM calls by default) probes toggle/selection state on at most 64 stateful roles (`CheckBox`, `RadioButton`, `TabItem`, `ListItem`, `TreeItem`, `MenuItem`, `DataItem`, `Button`, `SplitButton`).
- **Explicit single-step mutation (`windows_gui_input`)**:
  - `uia_toggle`: Target-fenced single `IUIAutomationTogglePattern::Toggle()` call. Reports `toggle_state_before`, `toggle_state_after`, `state_changed`, `foreground_before_hwnd`/`foreground_after_hwnd`, and `independent_verification_required: true`. Never loops blindly for tri-state controls, never falls back to clicking, and never forces focus.
  - `uia_select`: Target-fenced single `IUIAutomationSelectionItemPattern::Select()` call. Reports `is_selected_before`, `is_selected_after`, `state_changed`, foreground before/after, and `independent_verification_required: true`. Never falls back to clicking or forcing focus.
  - Both preserve local operator consent, PID/HWND/class verification, password/offscreen/disabled fail-closed gates, operation deadlines, and optional non-interference preflight (`require_target_foreground`, `min_session_idle_ms`, top-level or nested `preflight: { ... }`).
- **Reload requirement**: Adding `inspect_control_state`, `uia_toggle`, and `uia_select` updates plugin binaries, `plugin.json` manifests, and `scripts/start-stage-gui-input-session.ps1`; the local staging session and plugin host must be reloaded before remote MCP callers can invoke the new operations.


## GUI Performance Foundation (STEP-48)

### GDI Capture Contract Fix & Direct Display-Region Capture
- **`capture_rect_gdi` (`plugins/windows-gui-read/src/win32.rs`)**:
  - Wrapped GDI handles (`HDC`, memory `HDC`, `HBITMAP`, and selected object restoration) in RAII drop guards and checked `SelectObject` against both `NULL` and `HGDI_ERROR`.
  - Fixed the Microsoft `GetDIBits` selected-bitmap contract: `bmp` is now explicitly deselected from `mem_dc` (`SelectObject(mem_dc, old)`) *before* calling `GetDIBits`.
  - Enforced exact scanline readback (`lines == height`, via unit-tested `validate_get_dibits_scanlines`), failing closed on zero or partial scanlines.
  - Preserved window-only `PrintWindow(PW_RENDERFULLCONTENT)` capture with zero implicit desktop fallback, per-monitor DPI awareness, and negative virtual-desktop coordinates.
- **Direct Display/Desktop Region Capture**:
  - Added `capture_display_region` / `capture_desktop_region` on `GuiBackend`. When `crop_rect_px` is supplied for `target_type: "display"` or `"desktop"`, bounds are validated up front (`validate_crop_within_bounds`) and `BitBlt` captures only the requested rectangle directly (`direct_region_capture: true`, `crop_ms: 0`). Window captures continue using `PrintWindow` + post-capture crop only.
- **`CreateDIBSection` + `GdiFlush` Evaluation (Recorded Follow-Up)**:
  - `CreateDIBSection` + `GdiFlush` can eliminate the `GetDIBits` copy on large uncropped 4K captures, but with `staging-opt` and direct region capture already bringing cropped display capture+encode to `15 ms` and `PrintWindow`+encode to `33 ms`, replacing `GetDIBits` is queued as a bounded follow-up alongside WGC/DXGI.

### Opt-in Optimized Staging Profile (`staging-opt`)
- Added `[profile.staging-opt]` in root `Cargo.toml` (`inherits = "release"`, `opt-level = 3`, `lto = "thin"`, `codegen-units = 16`, `debug = false`). The default `debug` profile remains unchanged and usable.
- Added opt-in `-Profile debug|release|staging-opt` (default `debug`) to `scripts/start-stage-gui-input-session.ps1`.
- **Measured `windows-stage` Benchmark (`N = 7`, median / p95)**:
  - `display_png_1280` (4K DISPLAY2 -> 1280px PNG): `debug` `835.1 / 968.9 ms` wall (`823 ms` plugin, `569 ms` encode) vs `staging-opt` `133.6 / 140.7 ms` wall (`120 ms` plugin, `28 ms` encode) ? **6.25? faster**.
  - `display_crop_800x600_jpg420` (direct region `BitBlt`): `debug` `164.2 / 166.4 ms` wall (`152 ms` plugin) vs `staging-opt` `27.0 / 28.6 ms` wall (`15 ms` plugin: `11 ms` capture, `0 ms` crop, `4 ms` encode) ? **6.08? faster**.
  - `window_printwindow_jpg420` (ChatGPT `PrintWindow`): `debug` `361.8 / 364.2 ms` wall (`350 ms` plugin) vs `staging-opt` `44.5 / 45.2 ms` wall (`33 ms` plugin: `22 ms` capture, `2 ms` scale, `7 ms` encode) ? **8.13? faster**.
  - `uia_inspect_chatgpt_compact` (975 descendants, 103 returned): `debug` `402.2 / 468.6 ms` vs `staging-opt` `401.4 / 407.3 ms` (`uia_init_ms: 15`, `find_all_ms: 48`, `traversal_ms: 328`), confirming UIA is bound by cross-process COM IPC (queued for UIA caching in a later step).

### Phase Timing & Request Correlation (No Raw Content)
- **Hub (`server/src/dashboard/mcp.rs`, `pair.rs`)**: Generates opaque `request_id` (`req_<ms>_<seq>`), forwards it in device RPC, measures `hub_rpc_ms` and `hub_total_ms`, and attaches `_smh_timing` (including `client` timings and explicit `unavailable_phases: ["provider_model_wall_ms", "provider_to_hub_network_ms"]`) to JSON object responses.
- **Client (`client/src/plugins/mod.rs`, `external.rs`)**: Forwards `SMH_REQUEST_ID` to external plugins, measures `process_spawn_ms`, `plugin_exec_ms`, `artifact_stage_ms`, `client_total_ms`, `artifact_bytes`, and `artifact_chunks` in `RpcResponse.timing`.
- **Plugins (`windows_gui_read`, `windows_gui_input`)**: Report `plugin_total_ms`, optional `request_id`, capture stage timings (`capture_ms`, `crop_ms`, `downscale_ms`, `encode_ms`, `stage_write_ms`, `total_ms`, `direct_region_capture`, `capture_method`), and UIA `phase_timings_ms` (`uia_init_ms`, `find_all_ms`, `traversal_ms`, `total_ms`).

### Reload Instructions
- To activate the new hub/client/plugin instrumentation and/or `staging-opt` binaries:
  1. Build optimized binaries: `cargo build --profile staging-opt --locked --offline -p smh-server -p smh-client -p smh-plugin-windows-gui-read -p smh-plugin-windows-gui-input -p smh-plugin-terminal` (or omit `--profile staging-opt` for `debug`).
  2. Restart the local staging hub (`smh-server`) and relaunch the staging client session with `-Profile staging-opt` (or `-Profile debug`): `.\scripts\start-stage-gui-input-session.ps1 -Desktop -Terminal -Profile staging-opt`.

## STEP-49A: Opt-In Action + Fresh Observation and Scoped UIA Inspection

### Research and Own-vs-Reuse Judgment
- **References reviewed**:
  - `vercel-labs/agent-browser` (`https://github.com/vercel-labs/agent-browser`, commands reference `https://github.com/vercel-labs/agent-browser/blob/main/skill-data/core/references/commands.md`): `--observe` attaches post-action `data.observation` directly to an action reply; `snapshot -i` filters to interactive elements; `-s` scopes to a subtree; `@eN` refs and `--delta` diffs remain queued for `STEP-49B` and `STEP-49C`.
  - Microsoft `WinAppCli` (`https://github.com/microsoft/winappCli/blob/main/docs/ui-automation.md`, `https://github.com/microsoft/winappCli/blob/main/docs/guides/winui-performance.md`): `winapp ui inspect --app <name> --interactive` for typed/interactive UIA discovery and fail-closed selector scoping (`element_not_found` rather than silent fallback).
  - Microsoft Learn UIA element discovery (`https://learn.microsoft.com/en-us/windows/win32/winauto/uiauto-howto-find-ui-elements`).
- **Own vs. reuse**: Neither `agent-browser` (browser/CDP-only) nor `winappCli` (standalone C#/WinUI CLI) runs as a passive, target-fenced, consent-gated, `--locked --offline` SMH Rust plugin across arbitrary Win32/Electron/WinUI windows. SMH adopts their API/UX patterns directly in Rust and reuses `sha2` (already in `Cargo.lock`) for exact independent value verification.

### Implemented Capabilities
1. **Scoped/filterable read-only UIA inspection (`windows_gui_read` `inspect_window_text`)**:
   - Opt-in filters: `interactive_only`, `roles` (non-empty array, max 16), `name_contains`, `automation_id`, and `root_selector` (`{ role, name?, automation_id? }`, unique match required, fail-closed on 0 or >1 matches).
   - Fast-path `ControlType` filtering skips Name/Value/Rect/Pattern COM calls for non-matching nodes; `AutomationId` is queried only when `automation_id` is requested (zero default overhead).
   - Truthful stats: `filtered`, `complete`, and optional `scoped_root`.
2. **Bounded opt-in action + fresh observation (`windows_gui_input`)**:
   - `uia_set_value` accepts optional `observe: { mode: "verify_value", timeout_ms? }` (100?3000 ms, default 1500 ms). After mutation completes and releases its COM session, a fresh `IUIAutomation` + `ElementFromHandle` session reads the full control value (up to 32 KiB UTF-8, strict UTF-16 decode, password/offscreen fail-closed, no truncation-as-match) and compares SHA-256 + `exact_match` / `normalized_lf_match`. Never auto-sends; `independent_verification_required` drops to `false` only when `observation.exact_match == true`.
   - `uia_invoke` accepts optional `observe: { mode: "window_summary", max_nodes?, max_chars?, interactive_only?, roles?, name_contains?, timeout_ms? }`. After invoke completes and releases its COM session, a fresh read-only traversal returns bounded nodes with password redaction and truthful `status` (`ok`/`partial`/`timeout`/`error`) and `complete`.
   - Safety invariants preserved: target identity, consent, preflight, password, and deadline checks remain unchanged; preflight denial skips both action and observation; observation failure/timeout never retries or fails an already-completed mutation; unknown `observe` fields (including `auto_send`) are rejected fail-closed.

### Live Native Measurements (`windows-stage`, ChatGPT Electron `hwnd=264802`, 484 descendants)
- Unscoped `inspect_window_text` (`compact`): `108` nodes, `1,808` chars, `traversal_ms=215`, `elapsed_ms=260`, `plugin_total_ms=262`.
- `interactive_only: true`: `68` nodes, `879` chars, `traversal_ms=148`, `elapsed_ms=196`, `plugin_total_ms=198`.
- `roles: ["Edit", "Button"]`: `61` nodes, `791` chars, `traversal_ms=142`, `elapsed_ms=187`, `plugin_total_ms=190`.
- `root_selector: { role: "Group", name: "Conversation" }` + `interactive_only: true`: `165` subtree descendants, `12` nodes (-88.9%), `129` chars (-92.9%), `traversal_ms=35` (6.1x faster traversal), `elapsed_ms=161`, `plugin_total_ms=162` (`find_all_ms=110` includes root resolution).
- **RPC/spawn reduction**: Verified draft-and-send drops from `4` plugin RPCs (`uia_set_value` -> `verify_control_value` -> `uia_invoke` -> `inspect_window_text`) to `2` plugin RPCs (`uia_set_value` + `observe: verify_value` -> `uia_invoke` + `observe: window_summary`), without auto-send or fabricated provider speedup.

### Manifest / Reload & Activation Prerequisites
- **No manifest schema change required**: `inspect_window_text`, `uia_set_value`, and `uia_invoke` are existing allowlisted operations; all new fields are backward-compatible optional arguments.
- **No hub/client restart performed in STEP-49A**: Because external plugins are spawned per RPC, rebuilding `target/debug` immediately activated the STEP-49A plugin binaries on the running `windows-stage` client.
- **Activating `staging-opt` (when operator chooses to restart)**: Stop the running staging hub/client, ensure `target/staging-opt` is built (`cargo build --profile staging-opt --workspace --locked --offline`), and launch with `-Profile staging-opt` so both hub/client and plugin manifests point to `target/staging-opt`.
- **Queued (not dropped)**: `STEP-49B` (snapshot refs) and `STEP-49C` (incremental deltas).

## STEP-49L: Operator-Owned GUI Session Lifetime (Process-Bound Default)

### Research and Own-vs-Reuse Judgment
- **Official Microsoft references**:
  - `JOBOBJECT_BASIC_LIMIT_INFORMATION` (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, `0x2000`): `https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_basic_limit_information`
  - Win32 Job Objects (`CreateJobObject`, `SetInformationJobObject`, `AssignProcessToJobObject`): `https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects`
  - `GetProcessTimes` kernel `FILETIME` creation timestamp for PID-reuse-safe identity (`PID + creation_time_100ns`): `https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes`
  - Console control signals (`SetConsoleCtrlHandler` / `CTRL_CLOSE_EVENT`): `https://learn.microsoft.com/en-us/windows/console/handlerroutine`
- **Own vs. reuse**: PowerShell 5.1 has no built-in Job Object cmdlet, and SMH plugins are `--locked --offline` Rust binaries with zero external Win32 wrapper crates. We implement minimal, direct Win32 `kernel32.dll` FFI in `plugins/windows-gui-input/src/policy.rs` (`OpenProcess`, `WaitForSingleObject(0)`, `GetProcessTimes`, RAII `CloseHandle`) and an inline C# `Add-Type` `SmhOwnerLifetime` helper in `scripts/start-stage-gui-input-session.ps1`.

### Implemented Behavior
- **Default `owner_bound` lifetime (no mandatory 1800s TTL)**:
  - The local interactive foreground launcher writes `SMH_GUI_INPUT_SESSION_OWNER_FILE` (`smh-gui-owner.json`: `version=1`, `mode="owner_bound"`, `owner_pid`, `owner_creation_time_100ns`, `started_at`) and launches `smh-client.exe` assigned to an unnamed Win32 Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
  - Consent remains valid indefinitely while the original interactive foreground launcher process stays alive, and ends immediately on Ctrl+C, terminal close (even when PowerShell `finally` cannot run, because closing the Job Object handle terminates child processes), explicit `-Stop`, owner death, or PID reuse.
  - Remote callers cannot set, write, or renew `SMH_GUI_INPUT_SESSION_OWNER_FILE` or any local consent control.
- **Fail-closed plugin verification (`windows-gui-input`)**:
  - Re-validates `SMH_GUI_INPUT_SESSION_OWNER_FILE` on every RPC and pre-mutation recheck: missing, directory, >512 bytes, malformed JSON, unknown fields, zero PID/creation time, conflicting owner+timed env vars, `WaitForSingleObject(0) != WAIT_TIMEOUT` (`not_running`), `GetProcessTimes` creation-time mismatch (`pid_reused`), or inaccessible handle (`unverifiable`) all fail closed.
  - `session_status` reports `lifetime_mode` (`"owner_bound"` | `"timed"` | `"unconfigured"`), `remaining_secs: null` and `expires_at: null` when unlimited (`owner_bound`), `owner_file_configured`, `owner_pid`, `owner_alive`, and `owner_liveness`.
- **Optional `-Timed` compatibility mode**:
  - Passing `-Timed [-TtlSeconds 60..1800]` retains legacy finite-TTL leases and `-Renew`.
  - In default `owner_bound` mode, `-Renew` reports that renewal is not needed while the owner is alive (or fails closed if stale); `-Stop` writes the stop flag and removes both owner and lease markers; `-Status` inspects live owner liveness (`PID + creation_time_100ns`) or timed lease status.
- **Activation (no live restart performed in STEP-49L)**:
  - When ready to switch from the existing timed session to owner-bound mode: stop the current staging terminal (`Ctrl+C` or `-Stop`), rebuild if needed (`cargo build --profile staging-opt --workspace --locked --offline` or `debug`), and run:
    - `.\scripts\start-stage-gui-input-session.ps1 -Desktop -Terminal -Profile staging-opt` (or `-Profile debug`).
- **Queued (not dropped)**: `STEP-49B` (snapshot refs) and `STEP-49C` (incremental deltas).


## STEP-49B: Snapshot-Bound Element References

### Research, Licenses, and Own-vs-Reuse Judgment
- **References reviewed**:
  - `vercel-labs/agent-browser` (License: **Apache-2.0**): `https://github.com/vercel-labs/agent-browser` (`https://github.com/vercel-labs/agent-browser/blob/main/LICENSE`) ? assigns compact `@e1`, `@e2` refs per snapshot that invalidate on DOM/navigation change, backed by a persistent browser daemon.
  - `microsoft/playwright-mcp` (License: **Apache-2.0**): `https://github.com/microsoft/playwright-mcp` ? structured accessibility-tree snapshots with exact `ref` identifiers consumed by action tools inside a long-lived Node/Playwright MCP server.
  - Qwen `cua-driver` / `trycua/cua` (License: **MIT** for `trycua/cua`): `https://github.com/QwenLM/qwen-code/blob/main/packages/cua-driver/README.md`, `https://github.com/QwenLM/qwen-code/blob/main/packages/cua-driver/rust/Skills/cua-driver/SKILL.md`, `https://github.com/trycua/cua` ? mutually exclusive snapshot-bound accessibility `element_index` vs pixel `(x, y)` addressing with action observation inside a persistent daemon.
  - Microsoft UIA `IUIAutomationElement::GetRuntimeId`: `https://learn.microsoft.com/en-us/windows/win32/api/uiautomationclient/nf-uiautomationclient-iuiautomationelement-getruntimeid` and UIA error codes (`UIA_E_ELEMENTNOTAVAILABLE = 0x80040201`): `https://learn.microsoft.com/en-us/windows/win32/winauto/uiauto-error-codes` ? runtime IDs are opaque `SAFEARRAY` of `i32` valid only while the UI element exists; virtualized/re-rendered elements (e.g. Electron/Chromium DOM) can change runtime IDs or return `UIA_E_ELEMENTNOTAVAILABLE`.
- **Own vs. reuse**: None of `agent-browser` (CDP daemon), `playwright-mcp` (Node Playwright server), or `cua-driver` (persistent daemon) fits SMH's passive, per-RPC short-lived, `--locked --offline`, consent-gated Rust plugin architecture. We adopt their compact snapshot-bound `@eN`/`eN` reference pattern natively in shared crate `crates/windows-uia-patterns/src/snapshots.rs` (zero new external crates, zero daemon, zero semantic memory).

### Snapshot & Element Reference Contract
- **Opt-in snapshot creation (`windows_gui_read` -> `inspect_window_text`)**:
  - Default `include_refs: false` preserves exact prior output and zero extra COM/disk overhead.
  - With `include_refs: true` (and optional `ref_ttl_ms` in `5_000..=300_000`, default `120_000`), visible non-password nodes receive sequential short labels `e1..eN` (capped at `200` refs per snapshot) in both `compact` (`e1 Edit [...] "Ask ChatGPT"`) and `json` (`"ref": "e1"`) formats.
  - Password controls are redacted before ref assignment and never receive refs.
  - Persists a bounded mechanical JSON snapshot atomically (temp+rename) under `SMH_UIA_SNAPSHOT_DIR` or `%TEMP%\smh-uia-snapshots` (max `16` files, max `256 KiB` per file, expired/oldest pruned automatically) so short-lived per-RPC `windows-gui-read` and `windows-gui-input` processes share snapshot state without a daemon.
  - Returns `snapshot_id`, `snapshot_expires_at_ms`, `snapshot_ttl_ms`, and `ref_count`.
- **Target-directed resolution (`element_ref: { snapshot_id, ref }`)**:
  - Supported on `windows_gui_read` (`verify_control_value`, `inspect_control_state`) and `windows_gui_input` (`uia_set_value`, `uia_invoke`, `uia_toggle`, `uia_select`). Accepts `"eN"` or `"@eN"`.
  - Mutually exclusive with `selector` (supplying both or neither fails closed).
  - **Refs are NEVER permission**: `windows-gui-input` enforces consent, `owner_bound`/timed session validity, stop switch, single-window/desktop scope, and non-interference preflight BEFORE loading any snapshot file.
  - **Fail-closed binding & fresh re-resolution**: Rejects invalid/traversal `snapshot_id` or `ref`, missing/malformed/oversized/expired snapshots, `hwnd`/`pid`/`window_class` mismatch, PID reuse (`GetProcessTimes` `process_creation_time_100ns` mismatch), unknown refs, stale/changed UIA `runtime_id` (`IUIAutomationElement::GetRuntimeId` vtable index 4), offscreen controls, ambiguous (>1) matches, and password controls. Every action performs a fresh UIA traversal and re-resolution before mutation; zero implicit retries, refocus, or selector fallback.
  - Responses include `"resolved_ref": { "snapshot_id", "ref", "re_resolved_fresh": true }` when addressed via `element_ref`.

### Live Verification & Benchmark (`windows-stage`, ChatGPT `hwnd=264802`, `pid=25136`, 577 UIA descendants)
- **Native plugin timings (honest native vs. provider separation; provider/model LLM round-trip time is external to SMH)**:
  - `inspect_window_text(interactive_only=true, max_nodes=40, include_refs=false)`: `plugin_total_ms=245`, `elapsed_ms=242` (`uia_init_ms=24, find_all_ms=38, traversal_ms=180`).
  - `inspect_window_text(interactive_only=true, max_nodes=40, include_refs=true, ref_ttl_ms=180000)`: `plugin_total_ms=243`, `elapsed_ms=239` (`uia_init_ms=16, find_all_ms=30, traversal_ms=191`), `ref_count=40` persisted ? negligible overhead vs. baseline.
  - Scoped `inspect_window_text(roles=["Edit"], include_refs=true)`: `plugin_total_ms=118`, `complete=true`, `ref_count=1` (`e1 Edit "Ask ChatGPT"`).
  - Scoped `inspect_window_text(roles=["Button"], name_contains="Send", include_refs=true)`: `plugin_total_ms=249`, `complete=true`, `ref_count=1` (`e1 Button "Send"`).
  - Cross-process `inspect_control_state(element_ref={"snapshot_id":..., "ref":"@e3"})`: `plugin_total_ms=295`, `resolved_ref.re_resolved_fresh=true`, `final_matches=1`.
- **Payload/call impact**: Replaces repeated verbose `{ role, name, automation_id, expected_bounds_px }` objects with `{ snapshot_id, ref }` and binds to live `runtime_id` so dynamic control resizing (e.g., multiline composer height growth) does not break fresh post-action verification.
- **No live restart required**: Existing allowlisted plugin ops were extended in place; rebuilt `debug` and `staging-opt` plugin binaries take effect per-RPC without restarting the hub or client.

### Queued Follow-Ups (Kept Separate)
- `find_element` / `capture_element`: queued because exposing new plugin op names requires updating manifests and restarting the live staging client.
- `STEP-49C`: incremental UIA snapshot deltas.

## STEP-49C: Explicit Incremental UIA Snapshots & Bounded Correctness Fixes

### Research, Licenses, and Own-vs-Reuse Judgment
- **References reviewed**:
  - `vercel-labs/agent-browser` (License: **Apache-2.0**): `https://github.com/vercel-labs/agent-browser`, commands reference (`--delta`): `https://github.com/vercel-labs/agent-browser/blob/main/skill-data/core/references/commands.md`, skill doc (stale refs): `https://github.com/vercel-labs/agent-browser/blob/main/skill-data/core/SKILL.md` — `snapshot --delta` tracks per-tab and per-option-set history, returns `full`, `unchanged`, or `delta`, and falls back to `full` on URL change or large diffs inside a persistent daemon.
  - `microsoft/playwright-mcp` (License: **Apache-2.0**): `https://github.com/microsoft/playwright-mcp` — `--snapshot-mode` supports `incremental`, `full`, or `none` with structured accessibility snapshots and exact `ref` identifiers inside a long-lived Node/Playwright MCP server.
  - Microsoft UIA Runtime Identity & Diff Limitations:
    - `IUIAutomationElement::GetRuntimeId`: `https://learn.microsoft.com/en-us/windows/win32/api/uiautomationclient/nf-uiautomationclient-iuiautomationelement-getruntimeid`
    - `IUIAutomation::CompareRuntimeIds`: `https://learn.microsoft.com/en-us/previous-versions/dd388760(v=vs.85)`
    - UIA Overview / Tree Views: `https://learn.microsoft.com/en-us/windows/win32/winauto/ui-automation-specification`
    - UIA & MSAA: `https://learn.microsoft.com/en-us/windows/win32/winauto/uiauto-msaa`
    - Key UIA limits: runtime IDs are opaque `SAFEARRAY` of `i32` valid only while the element exists; Electron/Chromium DOM re-renders replace nodes (changing runtime IDs); virtualized lists recycle/unmount offscreen items; legacy MSAA (`IUIAutomationLegacyIAccessiblePattern`) updates may not raise UIA events.
- **Own vs. reuse**: Adopt `agent-browser --delta` / Playwright MCP `unchanged`/`delta`/`full` response semantics natively in `crates/windows-uia-patterns/src/snapshots.rs` + `plugins/windows-gui-read/src/main.rs` (passive per-RPC execution, zero daemon, zero watchers/polling, zero new crates, `--locked --offline`).

### Incremental Snapshot Contract (`windows_gui_read` -> `inspect_window_text`)
- **Opt-in activation**: Pass `previous_snapshot_id` (implies snapshot ref emission on the new read; default behavior without `previous_snapshot_id` is unchanged).
- **Strict baseline compatibility (`SnapshotQuerySignature`)**:
  - Compares canonicalized target (`hwnd`, `pid`, `process_creation_time_100ns`, `window_class`), `format`, `interactive_only`, `roles`, `name_contains`, `automation_id`, `root_selector`, `include_control_states`, `max_nodes`, and `max_text_chars`.
  - Requires fresh unique UIA `runtime_id` on both baseline and current nodes (no stale ref reuse, no semantic inference).
  - Never persists passwords or raw control values in snapshot files (stores `value_sha256` hash only alongside mechanical state: `role`, `name`, `automation_id`, `bounds_px`, `enabled`, `focused`, `toggle_state`, `is_selected`).
- **Response modes**:
  - `snapshot_mode: "unchanged"`: Omits `nodes_text` / `nodes`, returns new `snapshot_id` (bound to the fresh read), `previous_snapshot_id`, and `unchanged_count`.
  - `snapshot_mode: "delta"`: Omits `nodes_text` / `nodes`, returns new `snapshot_id`, `previous_snapshot_id`, `unchanged_count`, and deterministic `delta: { added, removed, changed }` (with `changed_fields` and new `ref`s bound to the new `snapshot_id`).
  - `snapshot_mode: "full"` with explicit `fallback_reason`:
    - `baseline_missing_or_invalid`, `baseline_expired`, `target_identity_mismatch`, `incompatible_query_parameters`
    - `incomplete_or_truncated_read` (truthful incomplete/truncated/timed-out baseline or current read MUST NOT infer deletions)
    - `missing_or_duplicate_runtime_id`, `ref_order_changed`, `excessive_delta` (>60% changed/added/removed or >80 delta items).

### Bounded Correctness Fixes
1. **`prune_snapshots` namespace & safety fix (`crates/windows-uia-patterns/src/snapshots.rs`)**:
   - Previously scanned and could delete any `.json` file in the configured snapshot directory.
   - Now restricts pruning strictly to verified SMH-owned snapshot files: regular non-reparse-point files (`symlink_metadata` + Windows `FILE_ATTRIBUTE_REPARSE_POINT` `0x0400` check), filename prefix `snap_` + `.json`, bounded read (`<= 256 KiB`), valid `UiSnapshot` schema with `owner == "smh-uia-snapshot-v1"` and `snapshot_id == file_stem`. Unrelated, malformed, non-owned, symlink/reparse-point, and subdirectory entries are preserved untouched (covered by `prune_preserves_unrelated_malformed_and_non_owned_files`).
2. **STEP-49B `uia_invoke` `observe: window_summary` `emitted_nodes=0` root cause & fix (`plugins/windows-gui-input/src/uia.rs`)**:
   - Root cause: `observe_window_summary_fresh_native` used wrong `IUIAutomationElement` COM vtable indices: `elem.vtbl_fn(34)` (`get_CurrentIsControlElement`, returning `TRUE=1` for all controls, causing `is_offscreen_probe_hidden` to skip every control) instead of `38` (`get_CurrentIsOffscreen`), and `elem.vtbl_fn(31)` (`get_CurrentIsKeyboardFocusable`) instead of `35` (`get_CurrentIsPassword`).
   - Fix: Exported canonical vtable index constants (`VTBL_ELEM_GET_RUNTIME_ID = 4`, `VTBL_ELEM_CURRENT_IS_PASSWORD = 35`, `VTBL_ELEM_CURRENT_IS_OFFSCREEN = 38`, etc.) in `crates/windows-uia-patterns/src/lib.rs` and updated `observe_window_summary_fresh_native` to use them.
3. **Multiline reflow verification**: Confirmed in unit tests (`incremental_snapshots_unchanged_delta_full_fallbacks_and_reflow_readback`) and live ChatGPT verification that `verify_control_value` via `element_ref` re-resolves by `runtime_id` when composer height/bounds change across multiline paste, while stale/changed `runtime_id` fails closed with zero weak fallback.

### Live Verification & Payload/Timing Benchmark (`windows-stage`, ChatGPT `hwnd=264802`, `pid=25136`, 639 descendants)
- **Validation**: `cargo test --workspace --locked --offline` (**136/136 passed**, 0 failed); `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` (0 warnings); rebuilt `debug` and `staging-opt` for `smh-plugin-windows-gui-read` and `smh-plugin-windows-gui-input` (no live hub/client restart required).
- **Live incremental snapshot measurements (honest native vs. provider separation)**:
  - Baseline `inspect_window_text(roles=["Edit","Button"], max_nodes=80, include_refs=true)`: `ref_count=76`, `complete=true`, `plugin_total_ms=258` (`uia_init_ms=16, find_all_ms=32, traversal_ms=204`), response ~4.8 KB (`nodes_text` ~4.1 KB).
  - Unchanged follow-up (`previous_snapshot_id`): `snapshot_mode="unchanged"`, `unchanged_count=76`, `plugin_total_ms=256` (fresh UIA COM traversal, no cache/watchers), response ~0.7 KB (**~85% JSON payload reduction**).
  - Incompatible filter (`roles=["Edit"]` against `["Edit","Button"]` baseline): `snapshot_mode="full"`, `fallback_reason="incompatible_query_parameters"`, `plugin_total_ms=129`.
  - Truncated read (`max_nodes=5`, `complete=false`, `truncated=true`): `snapshot_mode="full"`, `fallback_reason="incomplete_or_truncated_read"`, `plugin_total_ms=256` (no inferred deletions).

### Queued Follow-Ups (Not Dropped)
- `find_element` / `capture_element` (new plugin ops requiring manifest + client reload), UIA caching, OCR, WGC/DXGI.

## STEP-50A: Request-Local UIA Cache Read Optimization & SDK Vtable Audit

### Research, Licenses, and Own-vs-Reuse Judgment
- **Microsoft UIA Caching & SDK references**:
  - `IUIAutomationCacheRequest`: `https://learn.microsoft.com/en-us/windows/win32/api/uiautomationclient/nn-uiautomationclient-iuiautomationcacherequest`
  - `IUIAutomation::CreateCacheRequest`: `https://learn.microsoft.com/en-us/windows/win32/api/uiautomationclient/nf-uiautomationclient-iuiautomation-createcacherequest`
  - `IUIAutomationElement::FindAllBuildCache`: `https://learn.microsoft.com/en-us/windows/win32/api/uiautomationclient/nf-uiautomationclient-iuiautomationelement-findallbuildcache`
  - `IUIAutomationElement::BuildUpdatedCache`: `https://learn.microsoft.com/en-us/windows/win32/api/uiautomationclient/nf-uiautomationclient-iuiautomationelement-buildupdatedcache`
  - `IUIAutomationElement` cached getters & `AutomationElementMode`: `https://learn.microsoft.com/en-us/windows/win32/api/uiautomationclient/nn-uiautomationclient-iuiautomationelement`
  - Local authoritative Windows SDK header verified: `C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\um\UIAutomationClient.h`.
- **Ecosystem comparison & licenses**:
  - `microsoft/windows-rs` (`windows` crate, **MIT OR Apache-2.0**, `https://github.com/microsoft/windows-rs`): auto-generated typed COM/WinRT bindings including `IUIAutomationCacheRequest` and `FindAllBuildCache`, but adds heavy offline lockfile/crate surface.
  - `leexgone/uiautomation-rs` (**Apache-2.0**, `https://github.com/leexgone/uiautomation-rs`): higher-level Rust wrapper over `windows-rs` UIA; still pulls `windows` crate and wraps tree walkers/matchers rather than SMH's strict fail-closed password/offscreen HRESULT checks.
  - `pywinauto/pywinauto` (**BSD-3-Clause**, `https://github.com/pywinauto/pywinauto`): Python `comtypes` UIA backend with element attribute caching; not usable in native Rust plugins.
  - `microsoft/winappCli` (**MIT**, `https://github.com/microsoft/winappCli`): C#/.NET CLI with scoped `winapp ui inspect` commands; external CLI/runtime, not embeddable in SMH's passive offline Rust plugins.
- **Own vs. reuse**: Keep zero new crates (`--locked --offline`) and implement a small, SDK-verified request-local `IUIAutomationCacheRequest` + `FindAllBuildCache` path directly in `crates/windows-uia-patterns` + `plugins/windows-gui-read`.

### Windows SDK 10.0.26100.0 COM Vtable Audit
- Audited all hand-written COM vtable indices across `plugins/windows-gui-read/src/uia.rs`, `crates/windows-uia-patterns/src/lib.rs`, and `plugins/windows-gui-input/src/uia.rs` against `UIAutomationClient.h` (`10.0.26100.0`):
  - `plugins/windows-gui-read/src/uia.rs` & `crates/windows-uia-patterns/src/lib.rs`: **100% match**; shared typed constants (`VTBL_UIA_*`, `VTBL_CACHE_REQ_*`, `VTBL_ELEM_CURRENT_*`, `VTBL_ELEM_CACHED_*`, `VTBL_TEXT_PATTERN_DOCUMENT_RANGE=7`, `VTBL_TEXT_RANGE_GET_TEXT=12`, `UIA_*_PROPERTY_ID`) exported from `crates/windows-uia-patterns/src/lib.rs` and asserted in unit tests (including `size_of::<VariantRaw>() == 24` on 64-bit Windows).
  - **Latent finding in `plugins/windows-gui-input/src/uia.rs` (untouched per STEP-50A no-mutation-changes constraint)**: read-only helper `observe_value_fresh_native` lines 1293 & 1301 call `tp.vtbl_fn(8)` (`get_SupportedTextSelection`) instead of `7` (`get_DocumentRange`) and `range.vtbl_fn(6)` (`ExpandToEnclosingUnit`) instead of `12` (`GetText`) in its `TextPattern` fallback branch. Queued for a targeted follow-up fix using the shared constants now exported in `crates/windows-uia-patterns/src/lib.rs`.

### Opt-In Request-Local Cache Implementation (`windows_gui_read` -> `inspect_window_text` only)
- **Parameter**: Optional `use_cache: bool` (default `false` — preserves exact default JSON and zero overhead when omitted; rejects non-boolean values).
- **Minimal explicit property set**: Prefetches only `ControlType`, `IsOffscreen`, `BoundingRectangle`, `IsPassword`, `Name`, `IsEnabled`, `HasKeyboardFocus` (7 base properties), plus `AutomationId` when `automation_id` or `include_refs`, `RuntimeId` (`GetCachedPropertyValueEx` `VT_ARRAY|VT_I4`) when `include_refs`, and `TogglePattern`/`SelectionItemPattern` + cached state properties when `include_control_states`.
- **Password safety**: `UIA_ValueValuePropertyId` (30045) and `UIA_ValuePatternId` (10002) are **never** added to `IUIAutomationCacheRequest`. Using `AutomationElementMode_Full` (1), `ValuePattern` is read fresh and targeted **only** after both `is_password_probe_redacted(hr_pw, is_password)` and `is_password_like_control` pass.
- **Lifecycle & fallback**: Strictly request-local (all COM pointers released before returning; no persistent cache; no changes to mutations or `verify_control_value`). On `CreateCacheRequest`/`FindAllBuildCache` provider error, explicitly falls back to uncached `FindAll` with `stats.cache_mode = "fallback_uncached"` and `stats.cache_fallback_reason`.

### Paired Live Benchmark (`N=7` interleaved, `staging-opt`, `windows-stage`, 42/42 exact equivalence, 0 errors)
| Case (window, descendants -> returned) | Uncached `plugin_total_ms` med / p95 | Cached `plugin_total_ms` med / p95 | Uncached `traversal_ms` med | Cached `traversal_ms` med | Speedup (plugin med) | Spawn overhead med (`wall - plugin`) | `uia_init_ms` med |
| --- | --- | --- | --- | --- | --- | --- | --- |
| ChatGPT unscoped (594 -> 80) | 340 / 344 ms | 185 / 191 ms | 290 ms | 3 ms | **1.84x** | 12.3–12.5 ms | 15–16 ms |
| ChatGPT interactive (594 -> 80) | 235 / 238 ms | 181 / 183 ms | 185 ms | 2 ms | **1.30x** | 11.9–12.1 ms | 15 ms |
| ChatGPT scoped Edit/Button (594 -> 75) | 232 / 243 ms | 180 / 184 ms | 182 ms | 2 ms | **1.29x** | 12.1–12.2 ms | 15–16 ms |
| ChatGPT refs+delta `unchanged` (594 -> 75) | 247 / 275 ms | 190 / 192 ms | 193 ms | 2 ms | **1.30x** | 12.3–12.6 ms | 16 ms |
| PowerShell unscoped (22 -> 14) | 48 / 70 ms | 38 / 42 ms | 14 ms | 0 ms | **1.26x** | 12.6–12.8 ms | 16 ms |
| PowerShell refs+delta `unchanged` (22 -> 14) | 53 / 54 ms | 44 / 51 ms | 15 ms | 0 ms | **1.20x** | 12.7–12.9 ms | 16 ms |

- **Honest timing separation**: Measurements above are native plugin/OS timings only; external LLM/provider round-trip latency is separate and unchanged.

### Persistent Worker Decision (Data-Driven — Do Not Implement Yet)
- **Decision: DEFER persistent worker.** Measured per-RPC subprocess spawn overhead is **12–13 ms** median and COM/UIA init is **15–16 ms** median (**~28 ms combined**).
- On rich Chromium/Electron trees (ChatGPT), ~28 ms is only ~14% of the 190–203 ms cached wall time; the dominant remaining cost is cross-process provider `FindAllBuildCache` (~158–163 ms across 594 descendants). On small native windows (PowerShell), total cached wall time is already ~51–56 ms.
- Adding a long-lived worker would introduce STA/COM lifecycle, hang/crash supervision, and consent-isolation complexity for <=28 ms gain. Keep passive per-RPC execution; if further scoped UIA speedup is needed later, evaluate server-side UIA `ControlType` `PropertyCondition`/`OrCondition` filtering in `FindAllBuildCache` first.

### Validation & Queued Items
- `cargo test --workspace --locked --offline`: **137/137 passed** (0 failed).
- `cargo clippy --workspace --all-targets --locked --offline -- -D warnings`: **0 warnings**.
- Rebuilt `debug` + `staging-opt` for `smh-plugin-windows-gui-read` (per-RPC, no live restart required).
- **Queued (not dropped)**: fix latent `observe_value_fresh_native` `TextPattern` vtable slots (8->7, 6->12) in `windows-gui-input`, additional controls, `find_element`/`capture_element`, OCR, WGC/DXGI.

## STEP-50B � TextPattern Correctness & Additional Target-Directed Desktop Controls

### 1. Research, Licenses, and Own-vs-Reuse Judgment
- **Microsoft Windows UIA References (SDK `10.0.26100.0`, `UIAutomationClient.h` / `UIAutomationCore.h`)**:
  - `IUIAutomationExpandCollapsePattern` (`UIA_ExpandCollapsePatternId = 10005`, IID `619be086-1f4e-4ee4-bafa-210128738730`, slots `[3] Expand`, `[4] Collapse`, `[5] get_CurrentExpandCollapseState`, `[6] get_CachedExpandCollapseState`): `https://learn.microsoft.com/en-us/windows/win32/api/uiautomationclient/nn-uiautomationclient-iuiautomationexpandcollapsepattern`
  - `IUIAutomationScrollPattern` (`UIA_ScrollPatternId = 10004`, IID `88f4d42a-e881-459d-a77c-73bbbb7e02dc`, slots `[3] Scroll`, `[5..=10]` current percent/view-size/scrollable): `https://learn.microsoft.com/en-us/windows/win32/api/uiautomationclient/nn-uiautomationclient-iuiautomationscrollpattern`
  - `IUIAutomationScrollItemPattern` (`UIA_ScrollItemPatternId = 10017`, IID `b488300f-d015-4f19-9c29-bb595e3645ef`, slot `[3] ScrollIntoView`): `https://learn.microsoft.com/en-us/windows/win32/api/uiautomationclient/nn-uiautomationclient-iuiautomationscrollitempattern`
  - `IUIAutomationRangeValuePattern` (`UIA_RangeValuePatternId = 10003`, IID `59213f4f-7346-49e5-b120-80555987a148`, slots `[3] SetValue`, `[4..=9]` value/is_read_only/max/min/large_change/small_change): `https://learn.microsoft.com/en-us/windows/win32/api/uiautomationclient/nf-uiautomationclient-iuiautomationrangevaluepattern-setvalue`
- **Ecosystem Comparison**:
  - `microsoft/windows-rs` (**MIT OR Apache-2.0**, `https://github.com/microsoft/windows-rs`) � official bindings, heavy transitive footprint.
  - `leexgone/uiautomation-rs` (**Apache-2.0**, `https://github.com/leexgone/uiautomation-rs`) � ergonomic wrappers over `windows-rs`.
  - `pywinauto/pywinauto` (**BSD-3-Clause**, `https://github.com/pywinauto/pywinauto`) � Python UIA control wrappers (`uia_controls.py`).
  - `microsoft/winappCli` (**MIT**, `https://github.com/microsoft/winappcli`) � Windows app CLI tooling.
- **Decision (Own)**: Zero new crates (`--locked --offline`); extend shared `crates/windows-uia-patterns` with SDK-verified COM constants, IIDs, vtable slots, and safe-contract helpers reused by both `windows-gui-read` and `windows-gui-input`.

### 2. TextPattern Vtable Bug Fix & COM Slot Audit
- Fixed `observe_control_value_fresh_native` in `plugins/windows-gui-input/src/uia.rs`:
  - `IUIAutomationTextPattern::get_DocumentRange`: slot `8` (wrong � `get_SupportedTextSelection`) -> `VTBL_TEXT_PATTERN_DOCUMENT_RANGE` (`7`).
  - `IUIAutomationTextRange::GetText`: slot `6` (wrong � `CompareEndpoints`) -> `VTBL_TEXT_RANGE_GET_TEXT` (`12`).
  - Added direct `VTBL_ELEM_CURRENT_IS_PASSWORD` fail-closed probe, strict BSTR cleanup on negative HRESULT, and extracted `read_text_pattern_document_bounded` with a fake-COM-vtable regression test (`text_pattern_uses_sdk_slots_7_and_12_and_enforces_caps`).
- Audited all remaining COM vtable slots in `plugins/windows-gui-input/src/uia.rs` against SDK `10.0.26100.0`; replaced raw offscreen/password slot literals (`38`/`35`) with shared `smh_windows_uia_patterns` constants.

### 3. Read-Only & Target-Directed Desktop Controls
- **`plugins/windows-gui-read`**:
  - Extended `inspect_control_state` (`ControlPatternStates`) with `expand_collapse`, `scroll`, `scroll_item`, and `range_value` (with `supported`, `pattern_hr`, `state_hr`, and bounded pattern fields).
  - Extended `inspect_window_text` (`include_control_states: true` only; zero default overhead; cache-compatible across both cached and uncached paths) with optional `expand_collapse_state` (applicable roles) and `range_value` (applicable roles).
- **`plugins/windows-gui-input`**:
  - Added 4 target-directed single-action ops supporting exact `selector` OR snapshot `element_ref`, full owner/consent/stop/preflight/target-identity/deadline/password checks, separate observed before/after state, truthful `post_read_error` on post-read failure, and `independent_verification_required: true`:
    - `uia_expand_collapse` (`action: "expand" | "collapse"`, rejects `leaf_node`).
    - `uia_scroll` (bounded `horizontal_amount` / `vertical_amount`, rejects `no_amount`+`no_amount` and non-scrollable axes).
    - `uia_scroll_into_view` (`ScrollItemPattern::ScrollIntoView`; uniquely permits offscreen target resolution while staying fail-closed on `hr_off < 0` and passwords; reports before/after `is_offscreen` and `bounds_px`).
    - `uia_set_range_value` (finite `value`, rejects read-only and out-of-bounds `[minimum, maximum]`).
  - Registered the 4 ops in `plugins/windows-gui-input/plugin.json` and `scripts/start-stage-gui-input-session.ps1`.

### 4. Validation & Activation
- Workspace tests: **141 passed, 0 failed** (`cargo test --workspace --locked --offline`).
- Clippy: **0 warnings** (`cargo clippy --workspace --all-targets --locked --offline -- -D warnings`).
- Rebuilt both `debug` and `staging-opt` profiles for `smh-plugin-windows-gui-read` and `smh-plugin-windows-gui-input`.
- Live benign native read-only check on `ChatGPT` (`hwnd=264802`, `pid=25136`, `Edit "Ask ChatGPT"`): `inspect_control_state` returned all 6 pattern probes cleanly (`scroll_item.supported=true`, `pattern_hr=0x00000000`).
- **Live activation note**: Existing `owner_bound` staging session was NOT restarted. `windows_gui_read` picks up the extended `inspect_control_state` immediately on per-RPC spawn; to expose the 4 new `windows_gui_input` ops live, Sina must re-run `scripts/start-stage-gui-input-session.ps1` (regenerating the staged manifest with the 4 new op names) and restart the staging client.
- **Queued (unchanged)**: `find_element`/`capture_element`, bounded wait, OCR, WGC/DXGI; persistent worker remains deferred (~28 ms combined spawn+COM cost).

---

## STEP-50C: Precise Element Discovery, Element Capture & Bounded UI-State Waits (`dev/agent-comm-orchestration`)

### 1. Research, Sources, Licenses & Own-vs-Reuse Judgment
- **Microsoft UIA**:
  - `IUIAutomationElement` (`FindFirst`, `FindAll`, `GetRuntimeId`, `CurrentBoundingRectangle`): `https://learn.microsoft.com/en-us/previous-versions/dd319271(v=vs.85)`
- **WinAppCli (`microsoft/winappCli`, MIT)**:
  - UI Automation CLI docs (`winapp ui search`, `wait-for`, `screenshot`, `--root`, `--type`, window-only default vs `--capture-screen` opt-in): `https://github.com/microsoft/winappCli/blob/main/docs/ui-automation.md` and `https://learn.microsoft.com/en-us/windows/apps/dev-tools/winapp-cli/ui-automation`
- **Playwright MCP (`microsoft/playwright-mcp`, Apache-2.0)**:
  - `browser_wait_for`, `browser_take_screenshot` (`element` + `ref`), fresh accessibility snapshots: `https://github.com/microsoft/playwright-mcp`
- **agent-browser (`vercel-labs/agent-browser`, Apache-2.0)**:
  - `@eN` refs, `find`, `wait`, `screenshot`, fail-closed on hidden/disabled/obscured elements: `https://github.com/vercel-labs/agent-browser`
  - Timeout/hang lesson (per-stage watchdog bounds so hung native calls degrade cleanly instead of wedging): `https://github.com/vercel-labs/agent-browser/issues/1437`
- **Qwen / `cua-driver` & Legacy MSAA (`IAccessible`) Comparison**:
  - `trycua/cua` `cua-driver` Windows skill (`cua-driver.exe`): `https://github.com/trycua/cua/blob/main/libs/cua-driver/rust/Skills/cua-driver/WINDOWS.md`
  - **Documented Limits**: UIA already bridges standard Win32/MSAA controls via Microsoft's built-in MSAA-to-UIA proxy. Adding raw `IAccessible` or legacy Win32 child-HWND fallbacks lacks uniform runtime IDs, pattern contracts, and per-monitor DPI reliability and risks hangs/partial trees. STEP-50C stays strictly on UIA; legacy/virtualized/owner-drawn controls remain explicitly documented and queued rather than doing a broad legacy automation rewrite.
- **Decision (Own / Reuse Internal)**: Zero new crates (`--locked --offline`); new modular `plugins/windows-gui-read/src/step50c.rs` composes existing `GuiBackend` UIA traversal/cache (`inspect_window_text`, `inspect_control_state`, `verify_control_value`), window-only GDI capture/crop/codec/artifact staging (`handle_capture`), and shared `crates/windows-uia-patterns::snapshots`.

### 2. New Read-Only Operations (`plugins/windows-gui-read`)
All three operations are strictly read-only (zero mutation, zero focus change, zero watchers, zero autonomous retries, zero semantic decisions):
- **`find_element`**:
  - Requires exact `hwnd` + `expected_pid` (enforcing single-window scope when active) and explicit typed `selector` (at least one of `role`, `name`, `name_contains`, `automation_id`, plus optional `expected_bounds_px`), with optional bounded container scope (`root_role`/`root_name`/`root_automation_id` or `root: {...}`), opt-in `use_cache`, and `include_control_states`.
  - Returns truthful `status` (`"unique"`, `"ambiguous"`, `"not_found"`, `"incomplete"`) with bounded candidate preview (`max_candidates: 1..=10`, default `5`), avoiding full-tree payload.
  - Opt-in `include_ref: true` persists a compact 1-node `UiSnapshot` (`ref: "e1"`) only when `status == "unique"` and complete (`!truncated && !timed_out`).
- **`capture_element`**:
  - Accepts mutually exclusive exact `selector` or `element_ref` (`{ snapshot_id, ref }`), resolves fresh element bounds via `inspect_control_state` (enforcing PID, non-offscreen, non-password/protected, uniqueness, and stale runtime ID checks).
  - Computes padded crop (`padding_px: 0..=64`, default `0`) using signed 64-bit arithmetic (`clamp_padded_element_crop`) for negative multi-monitor origins and mixed DPI, clamped strictly inside the validated target window bounds (**window-only capture; no implicit desktop fallback or occluder exposure**).
  - Reuses existing PNG/JPEG codecs, size caps, metadata, and `smh_artifact_stage` staging. Fails closed on stale, ambiguous, offscreen, zero/invalid bounds, out-of-window, or password/protected controls.
- **`wait_for_ui_state`**:
  - Explicit mechanical predicates: `control_present`, `control_absent`, `control_enabled`, `control_disabled`, `toggle_state`, `is_selected`, `expand_collapse_state`, `value_equals` (fresh exact SHA-256 verification), `range_value_equals` (finite number + non-negative tolerance).
  - Strict bounds: `timeout_ms` (`100..=10_000`, default `2000`), `interval_ms` (`50..=1000`, default `150`), `max_attempts` (`1..=50`, default `20`), `per_attempt_timeout_ms` (`200..=3000`, default `1000`).
  - Re-verifies live target window/PID identity on every attempt (`status: "target_invalid"` if lost/changed). Truthful status: `"matched"`, `"timeout"`, `"incomplete"`, `"read_error"`, `"target_invalid"`. **Never infers `control_absent` from a failed, timed-out, or truncated read.**
  - **Synchronous COM Caveat**: Individual Win32 UIA COM calls are synchronous and cannot be preempted mid-call; wall-clock timeout is enforced between attempts and bounded externally by the SMH plugin RPC timeout.

### 3. Native Worker Measurements (`target/staging-opt/smh-plugin-windows-gui-read.exe`, ChatGPT `hwnd=264802`, `pid=25136`)
Measured directly via stdio JSON-RPC on `windows-stage` (native/worker only; no provider/model wall speedup claimed):
- `inspect_window_text` (default full tree): `17,388` bytes (122 nodes), `native_ms=360`, `wall_ms=435`.
- `find_element` (direct, `Edit "Ask ChatGPT"`): `751` bytes (**95.7% smaller JSON payload**), `status=unique`, `native_ms=124`, `wall_ms=139`.
- `find_element` (`use_cache=true`, `include_ref=true`): `949` bytes, `status=unique`, `cache=request_local`, `ref=e1`, `native_ms=190`, `wall_ms=208`.
- `capture_screen` (window JPEG q80): `160,354` bytes (**5 chunks**, `1920x1080`), `total_ms=41`, `wall_ms=53`.
- `capture_element` (via `element_ref`, `padding_px=8`, JPEG q80): `2,404` bytes (**98.5% smaller image payload, 1 chunk vs 5**, `504x79`), `resolve_ms=127`, `total_ms=153`, `wall_ms=165`.
- `wait_for_ui_state` (`control_present`, `Edit "Ask ChatGPT"`): `status=matched`, `attempts=1`, `elapsed_ms=194`, `wall_ms=206`.
- `wait_for_ui_state` (`control_present`, nonexistent button, `timeout_ms=300`, `max_attempts=2`): `status=incomplete` (2nd attempt clamped below UIA read time, truthfully reporting `incomplete` without inferring absence), `attempts=2`, `elapsed_ms=425`, `wall_ms=437`.

### 4. Validation & Combined Local Reload Instructions (STEP-50B + STEP-50C)
- Workspace tests: **144 passed, 0 failed** (`cargo test --workspace --locked --offline`).
- Clippy: **0 warnings** (`cargo clippy --workspace --all-targets --locked --offline -- -D warnings`).
- Built both `debug` and `staging-opt` profiles (`--locked --offline`) for `smh-plugin-windows-gui-read`; registered `find_element`, `capture_element`, `wait_for_ui_state` in `plugins/windows-gui-read/plugin.json` and `scripts/start-stage-gui-input-session.ps1`.
- **Combined Local Reload for STEP-50B + STEP-50C** (existing `owner_bound` staging session was NOT restarted):
  1. In the foreground staging terminal on `windows-stage`, press `Ctrl+C` (or run the local Stop switch) to end the current `owner_bound` staging session cleanly.
  2. Re-run `.\scripts\start-stage-gui-input-session.ps1 -Desktop -Terminal -Profile staging-opt` (this regenerates the staged plugin manifests exposing both STEP-50B's 4 `windows_gui_input` ops — `uia_expand_collapse`, `uia_scroll`, `uia_scroll_into_view`, `uia_set_range_value` — and STEP-50C's 3 `windows_gui_read` ops — `find_element`, `capture_element`, `wait_for_ui_state` — and starts a fresh `owner_bound` staging client).
  3. No hub restart or ACL/config change is required unless plugin ACLs are explicitly customized beyond the staged manifests.
- **Queued (unchanged)**: OCR (STEP-51), WGC/DXGI (STEP-52), resize/image delivery improvements, remaining legacy/virtualized controls, and final GUI acceptance.
---

## STEP-51 — Local OCR and Focused Read-Path Correctness (dev/agent-comm-orchestration)

### 1. Research & Own-vs-Reuse Judgment

| Option | Source URL | License | Dependencies / Offline Packaging | Maintenance & Accuracy | Verdict |
| --- | --- | --- | --- | --- | --- |
| **Windows built-in `Windows.Media.Ocr` (WinRT)** | [OcrEngine](https://learn.microsoft.com/en-us/uwp/api/windows.media.ocr.ocrengine?view=winrt-28000), [OcrWord](https://learn.microsoft.com/en-us/uwp/api/windows.media.ocr.ocrword?view=winrt-28000), [IDL ref](https://github.com/tpn/winsdk-10/blob/master/Include/10.0.16299.0/winrt/windows.media.ocr.idl) | Windows OS component | Zero external models or crates when called via direct WinRT COM FFI (`runtimeobject.lib`). Keeps `cargo --locked --offline` intact. Uses installed Windows OCR language packs (`en-US`, `ja` verified on `windows-stage`, `MaxImageDimension = 10000`). | OS-maintained; solid printed UI text accuracy across installed packs; does **not** expose per-word confidence scores; no built-in preprocessing. | **Selected (own thin WinRT FFI)** |
| **`screenpipe/uniOCR`** (`uni-ocr` v0.1.5) | [GitHub](https://github.com/screenpipe/uniOCR), [crates.io](https://crates.io/crates/uni-ocr) | MIT OR Apache-2.0 | Pulls `tokio`, `windows`, and multi-backend/cloud wrappers; breaks offline `--locked --offline` workflow. | Actively developed but bundles unneeded async runtime + cloud backends. | Rejected |
| **`accessware/native-ocr`** | [GitHub](https://github.com/accessware/native-ocr) | MIT | Pulls `windows` crate (breaks `--locked --offline`) and omits explicit caller language listing/validation + bounded async cancellation contract. | Lightweight wrapper over native OS OCR. | Rejected |
| **`robertknight/ocrs` + `RTen`** (`ocrs` v0.7.0) | [GitHub](https://github.com/robertknight/ocrs), [crates.io](https://crates.io/crates/ocrs/0.7.0) | MIT OR Apache-2.0 (code); CC BY-SA 4.0 (HierText models) | Requires downloading external `.rten`/ONNX model files at runtime; adds heavy ML deps. | Early preview ("Expect more errors than commercial OCR engines"); **Latin alphabet only** (cannot recognize `ja`). | Rejected |

**Decision**: Implement a minimal, audited direct WinRT COM FFI module (`plugins/windows-gui-read/src/ocr.rs`) linked against `runtimeobject.lib` with IIDs and vtable slots verified directly against local Windows SDK `10.0.26100.0` (`windows.media.ocr.h`, `windows.globalization.h`, `windows.graphics.imaging.h`, `asyncinfo.h`, `MemoryBuffer.h`). Zero new crates added; `--locked --offline` remains fully intact; UIA remains primary.

### 2. Focused Read-Path Correctness Fixes (`plugins/windows-gui-read/src/step50c.rs`)
- **`capture_element` pre-capture target identity & geometry recheck**: Added `verify_capture_target_identity_and_geometry` immediately before `backend.capture_window(hwnd)` to re-verify live `hwnd`, `pid`, `class_name`, `bounds_px`, and `query_process_creation_time_100ns` (when non-mock), failing closed on reused HWND, changed PID/process identity, or shifted window bounds. Response includes `pre_capture_identity_verified: true` and an explicit `non_atomic_race_note` documenting that Win32 window inspection and capture are non-atomic.
- **`wait_for_ui_state` honest deadline semantics**: Enforces `MIN_NEW_ATTEMPT_BUDGET_MS = 100` so a new UIA poll is skipped if remaining budget is too small to complete cleanly. Reports `elapsed_ms`, `overshoot_ms`, `skipped_due_to_insufficient_budget`, and `deadline_semantics: "best_effort_between_attempts"`. Never claims strict preemptive COM deadline cancellation and never infers element absence from an incomplete/truncated read.
- **Regression tests**: Added `step51_capture_element_rejects_changed_bounds_and_reused_hwnd_before_capture` and `step51_wait_for_ui_state_skips_insufficient_budget_and_reports_honest_overshoot`.

### 3. Local OCR Contract (`plugins/windows-gui-read/src/ocr.rs`)
- **`list_ocr_languages`**: Returns installed local `Windows.Media.Ocr` languages (`language_tag`, `display_name`), `max_image_dimension_px`, `local_only: true`, `confidence_supported: false`.
- **`ocr_read`**: Caller-requested only; requires explicit `target_type` in `{"window", "element", "artifact"}` (explicitly rejects `"desktop"` / implicit desktop fallback).
  - **`window`**: Target-fenced (`hwnd` + `expected_pid`), pre-capture identity/geometry recheck, optional `crop_rect_px` validated inside target window bounds.
  - **`element`**: Exact `selector` or snapshot `element_ref` + optional `padding_px`, fresh bounds + pre-capture identity/geometry recheck, target-only window crop.
  - **`artifact`**: Authorized staged PNG inside `SMH_ARTIFACT_STAGING_DIR` (`staged_file`, path-traversal blocked) or bounded `image_png_base64` (<= 8 MiB), with optional `coordinate_mapping` (`origin_screen_px`, `scale_x`, `scale_y`).
  - **Language handling**: Validates exact requested BCP-47 `language` against installed packs and returns explicit `unsupported_language` error with available tags when missing.
  - **Bounds & physical coordinate mapping**: Enforces `max_dimension_px` (<= 4096, also clamped to engine `MaxImageDimension`), `max_chars` (default 8,000 / hard 24,000), `max_lines` (200 / 500), `max_words` (2,000 / 5,000), `timeout_ms` (200..=10,000 with `IAsyncInfo::Cancel()` on timeout). Maps every line and word rect into physical screen coordinates (`bounds_screen_px`) accounting for target/crop origin, DPI, and downscale factors (supporting negative multi-monitor origins).
  - **Truthful metadata**: Always reports `local_only: true`, `uia_first_policy: "uia_primary_ocr_caller_requested_only"`, `confidence_supported: false`, `not_for_exact_draft_verification: true`, `complete`, `truncated`, and native `timings_ms` (`capture_or_decode_ms`, `downscale_ms`, `ocr_ms`, `total_ms`).

### 4. Benchmark & Comparison (Benign Inaccessible-Text Fixture, `staging-opt`, `windows-stage`)
Fixture: Owner-drawn WinForms window (`SMH-STEP51-OCR-Fixture`, physical `820x374` at `(150, 150)` on 125% DPI display) painting 3 canvas lines via `Graphics.DrawString`: `Invoice #4092 Café Résumé 2026`, `Status: READY 100% OK`, and `日本語テスト 確認 2026`.

| Path | Samples (N) | Native OCR (med / p95) | Plugin Total (med / p95) | Process Wall (med / p95) | Peak Working Set (med / p95) | Output Bytes | Result / Accuracy Notes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **UIA (`inspect_window_text`)** | 1 | — | — | 129 ms | — | 1,267 B | **0 painted controls exposed** (proves OCR necessity for owner-drawn/canvas text) |
| **Window Capture PNG (`capture_screen`)** | 1 | — | 12 ms | 33 ms | — | 6,647 B (640x260 PNG) | Full lossless pixels for vision fallback or later artifact OCR |
| **Window Capture JPEG q80 (`capture_screen`)** | 1 | — | 14 ms | 29 ms | — | — | Compact visual snapshot for Gemini multimodal vision |
| **OCR Full Window (`en-US`)** | 7 | 17 / 17 ms | 31 / 34 ms | 45 / 50 ms | 16.60 / 17.01 MB | 3,978 B | Read `Invoice #4092 Café Résumé 2026` at `(193,219,290x16)`; `OK` misread as `0K`; includes title-bar chrome noise |
| **OCR Cropped Region (`en-US`, 460x65)** | 7 | 11 / 11 ms | 26 / 27 ms | 37 / 38 ms | — | 2,250 B | **35% faster OCR, 43% smaller JSON**, zero chrome noise, pixel-identical `(193,219,290x16)` screen mapping |
| **OCR Cropped Region (`ja`, 460x75)** | 7 | 31 / 32 ms | 46 / 48 ms | 58 / 60 ms | — | 2,365 B | Read `日 本 語 テ ス ト` at `(195,362,107x27)`; WinRT `ja` adds spaces between CJK glyphs and dropped fainter trailing characters |
| **OCR Staged Artifact (`en-US`)** | 7 | — | — | 46 / 60 ms | 14.50 / 14.51 MB | 3,041 B (full) / 1,941 B (crop) | Reuses staged PNG without re-capturing window |

**Practical guidance (UIA vs. Local OCR vs. Gemini Vision fallback)**:
- **UIA first**: Always use UIA for standard controls, exact draft verification (`verify_control_value`), selectors, and state patterns.
- **Local OCR (`ocr_read`)**: Use on explicit caller request for painted/canvas/PDF/remote-desktop text invisible to UIA; prefer `crop_rect_px` or `element` scope to cut latency/noise. Never use OCR output for exact draft verification (`O`/`0`, `I`/`l` confusions occur in real runs; `Windows.Media.Ocr` returns no confidence score).
- **Gemini vision fallback (`capture_screen` / `capture_element` JPEG/PNG)**: Escalate to vision when layout semantics, icons, color/visual state, low-contrast/stylized fonts, or languages without installed Windows OCR packs are needed.

### 5. Validation, Reload & Queue
- **Validation**: `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` clean (0 warnings); `cargo test --workspace --locked --offline` **149/149 passed** (including native WinRT OCR test); `debug` and `staging-opt` builds of `smh-plugin-windows-gui-read` succeeded `--locked --offline`.
- **Manifest & launcher**: Registered `list_ocr_languages` and `ocr_read` in `plugins/windows-gui-read/plugin.json` and `scripts/start-stage-gui-input-session.ps1`.
- **Reload**: Live staging hub/client was **not** restarted. To activate `list_ocr_languages` and `ocr_read` on `windows-stage`, Sina can stop and relaunch the local staging session via `scripts/start-stage-gui-input-session.ps1` (using `staging-opt` profile).
- **Queued next**: STEP-52 WGC/DXGI capture path, image resize/delivery ergonomics, legacy/virtualized controls, and final GUI acceptance.

## STEP-52A: GPU-Backed Visual Capture Evaluation & Opt-In Backends

### 1. Research & Own-vs-Reuse Decision
| Source / Crate | URL | License | Decision | Rationale |
| :--- | :--- | :--- | :--- | :--- |
| Microsoft WGC (`Direct3D11CaptureFramePool`, `Create`, `Recreate`) | https://learn.microsoft.com/en-us/uwp/api/windows.graphics.capture.direct3d11captureframepool?view=winrt-28000 | Microsoft Docs | Target API | Windows 10 1803+ (10.0.17134.0); `CreateFreeThreaded` avoids `DispatcherQueue`; supports window (`CreateForWindow`) and monitor (`CreateForMonitor`) capture with D3D11 staging readback. |
| Microsoft DXGI Desktop Duplication (`IDXGIOutputDuplication`, `GetFrameDirtyRects`) | https://learn.microsoft.com/en-us/windows/win32/api/dxgi1_2/nn-dxgi1_2-idxgioutputduplication | Microsoft Docs | Target API (display-only) | `DuplicateOutput` yields `DXGI_FORMAT_B8G8R8A8_UNORM` (HDR `R16G16B16A16_FLOAT` detected & rejected cleanly); move rects applied before dirty rects; display-only (never used for window targets to prevent exposing occluders). |
| Microsoft GDI `CreateDIBSection` + `GdiFlush` | https://learn.microsoft.com/en-us/windows/win32/api/wingdi/nf-wingdi-createdibsection | Microsoft Docs | Implemented (`gdi_dib_section`) | Direct DIB memory readback after `GdiFlush()` eliminates the separate `GetDIBits` copy while keeping zero GPU cold-start overhead. |
| `microsoft/windows-rs` (`windows` v0.61.3) | https://microsoft.github.io/windows-docs-rs/doc/windows/Graphics/DirectX/Direct3D11/index.html | MIT OR Apache-2.0 | **Reused** (opt-in feature `gpu-capture`) | Official Microsoft Win32/WinRT bindings for WGC + DXGI + D3D11 without bespoke COM FFI; adds only 11 official `windows-*` crates locked in `Cargo.lock`; preserves `--locked --offline` builds and gives full control over one-shot deadlines, teardown, HDR/row-pitch checks, and capture-indicator policy. |
| `NiiightmareXD/windows-capture` (v2.0.1) | https://github.com/NiiightmareXD/windows-capture | MIT | Rejected | Streaming callback-loop architecture + video/audio encoder dependencies are mismatched for strict bounded one-shot per-RPC plugin capture. |
| `RobbyV2/dxgi-capture-rs` | https://github.com/RobbyV2/dxgi-capture-rs | MIT | Rejected | DXGI-only (no WGC window capture) and edition 2024 constraint. |
| `nashaofu/xcap` | https://github.com/nashaofu/xcap | Apache-2.0 | Rejected | Cross-platform wrapper pulling heavy `image`/OS deps without fine-grained one-shot deadline, HDR, dirty/move rect, or capture-indicator control. |
| `microsoft/winappCli` | https://github.com/microsoft/winappcli | MIT | Rejected | Standalone developer CLI, not an embeddable Rust library. |

### 2. Implementation & Safety Invariants (`plugins/windows-gui-read`)
- **Opt-in Cargo feature**: `gpu-capture` (default-enabled; `--no-default-features` compiles cleanly with zero warnings and reports WGC/DXGI unavailable).
- **New op**: `list_capture_backends` (added to `plugin.json` and `scripts/start-stage-gui-input-session.ps1`) reporting host GPU adapter, backend availability, mechanisms, and enforced safety flags (`capture_indicator_bypass_disabled: true`, `window_desktop_fallback_disabled: true`, `continuous_background_capture: false`).
- **Opt-in capture parameters** on `capture_screen`, `capture_element`, and `ocr_read` (`window`/`element`):
  - `capture_backend`: `"gdi"` (default), `"gdi_dib_section"`, `"wgc"`, `"dxgi"`.
  - `allow_fallback`: `false` by default; when `true`, falls back strictly to `gdi` on the **same target scope** only (window targets NEVER fall back to desktop or unrelated windows).
  - `capture_timeout_ms`: `100..=5000` (default `1500`).
- **Strict invariants**:
  - `dxgi` is **display-only** (`dxgi_display_only` rejects `window`, `element`, and `desktop` even when `allow_fallback: true`).
  - `wgc` never bypasses the Windows capture indicator (`IsBorderRequired` is never disabled) and never bypasses DRM/protected content or operator consent.
  - Strict one-shot bounded capture with deterministic teardown (`frame.Close()`, `session.Close()`, `pool.Close()`, `ReleaseFrame()`); WinRT MTA is initialized once per process via `OnceLock` (avoiding premature `RoUninitialize()` races with `CreateFreeThreaded` background worker teardown).
  - Row-pitch (`RowPitch`) padding is handled explicitly during BGRA->RGB conversion; HDR (`DXGI_FORMAT_R16G16B16A16_FLOAT`) surfaces fail closed cleanly rather than misinterpreting pixel bytes.
  - Zero core/hub/ACL/session changes.

### 3. Benchmark Results (`windows-stage`, `staging-opt`, AMD Radeon RX 6800 XT, Windows 11 Build 28000)

#### A. Cold Per-RPC Subprocess Spawns (`N = 7`, JPEG q=80)
| Target | Backend | Wall p50 / p95 (ms) | Plugin p50 / p95 (ms) | Init / Acq / RB / Enc p50 (ms) | Peak Mem p50 (MB) | Payload (bytes / chunks) | Notes |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `DISPLAY2` (4K `3840x2160`, 120 DPI 1.25x, `x=0`) | `gdi` | 193.9 / 257.1 | 156 / 159 | 0 / 91 / 0 / 62 | 120.1 | 656,056 / 21 | Default |
| `DISPLAY2` (4K) | `gdi_dib_section` | **181.4 / 187.3** | **138 / 144** | 0 / 58 / 14 / 61 | **117.7** | 656,087 / 21 | Fastest cold 4K (-11.5% plugin) |
| `DISPLAY2` (4K) | `dxgi` | 202.2 / **202.7** | 164 / 166 | 50 / 16 / 23 / 61 | 117.3 | 656,087 / 21 | `dirty=1, move=0`, tightest tail |
| `DISPLAY2` (4K) | `wgc` | 293.0 / 295.7 | 257 / 260 | 151 / 14 / 22 / 62 | 127.0 | 656,178 / 21 | 151ms cold WGC init dominates |
| `DISPLAY2` Crop (`800x600`, direct region) | `gdi` | 61.7 / 62.5 | 13 / 16 | 0 / 9 / 0 / 3 | 15.1 | 24,003 / 1 | `direct_region_capture=true` |
| `DISPLAY2` Crop (`800x600`, direct region) | `gdi_dib_section` | 61.8 / 62.5 | **11 / 15** | 0 / 5 / 0 / 3 | 15.6 | 24,003 / 1 | `direct_region_capture=true` |
| `DISPLAY1` (1080p, neg origin `x=-1920`, 96 DPI 1.0x) | `gdi` | 93.2 / 108.3 | 41 / 43 | 0 / 25 / 0 / 15 | 36.8 | 114,187 / 4 | Negative-origin verified |
| `DISPLAY1` (1080p, `x=-1920`) | `gdi_dib_section` | **62.3 / 92.1** | **36 / 42** | 0 / 15 / 3 / 15 | **34.3** | 114,237 / 4 | Fastest cold 1080p |
| `DISPLAY1` (1080p, `x=-1920`) | `dxgi` | 124.7 / 138.1 | 99 / 101 | 49 / 16 / 6 / 14 | 44.2 | 114,151 / 4 | `dirty=1, move=0` |
| ChatGPT Window (`hwnd=264802`, `1920x1080`, 120 DPI) | `gdi` | 77.6 / 78.0 | 40 / 41 | 0 / 23 / 0 / 16 | 24.8 | 171,820 / 6 | `gdi_print_window` |
| ChatGPT Window (`hwnd=264802`, `1920x1080`) | `gdi_dib_section` | **62.6 / 76.5** | **34 / 37** | 0 / 13 / 3 / 15 | **23.2** | 161,924 / 5 | Fastest cold window (-15% plugin) |
| ChatGPT Window (`hwnd=264802`, `1920x1080`) | `wgc` | 217.4 / 233.9 | 183 / 201 | 147 / 8 / 6 / 16 | 61.0 | 166,860 / 6 | 14ms acq+rb, 147ms cold init |

#### B. Repeated In-Process Explicit One-Shot Requests (`N = 9`, JPEG q=80)
| Target | Backend | Init / Acq / RB / Enc p50 (ms) | Total p50 / p95 (ms) | Payload (bytes / chunks) |
| :--- | :--- | :---: | :---: | :---: |
| `DISPLAY2` (4K, `x=0`, 1.25x) | `gdi` | 0 / 81 / 0 / 62.2 | 143.8 / 166.1 | 649,771 / 20 |
| `DISPLAY2` (4K) | `gdi_dib_section` | 0 / 49 / 14 / 61.7 | **127.2 / 157.1** | 648,054 / 20 |
| `DISPLAY2` (4K) | `dxgi` | 36 / 16 / 24 / 65.6 | 164.0 / 165.5 | 654,314 / 20 |
| `DISPLAY2` (4K) | `wgc` | 118 / 14 / 22 / 63.0 | 219.9 / 261.5 | 654,382 / 20 |
| `DISPLAY1` (1080p, `x=-1920`, 1.0x) | `gdi` | 0 / 23 / 0 / 14.9 | 38.7 / 54.1 | 113,436 / 4 |
| `DISPLAY1` (1080p, `x=-1920`) | `gdi_dib_section` | 0 / 14 / 3 / 14.8 | **33.0 / 35.7** | 113,510 / 4 |
| `DISPLAY1` (1080p, `x=-1920`) | `dxgi` | 36 / 16 / 6 / 14.9 | 84.6 / 84.9 | 113,547 / 4 |
| `DISPLAY1` (1080p, `x=-1920`) | `wgc` | 117 / 8 / 6 / 15.4 | 149.9 / 154.8 | 113,457 / 4 |
| ChatGPT Window (`hwnd=264802`, `1920x1080`) | `gdi` | 0 / 22 / 0 / 15.9 | 38.6 / 41.3 | 173,787 / 6 |
| ChatGPT Window (`hwnd=264802`) | `gdi_dib_section` | 0 / 13 / 3 / 15.8 | **33.1 / 36.3** | 173,837 / 6 |
| ChatGPT Window (`hwnd=264802`) | `wgc` | 113 / 6 / 6 / 16.4 | 144.5 / 153.0 | 178,794 / 6 |

#### C. Controlled Fixture Safety Verification (`SMH-STEP52A-Target` Blue + `SMH-STEP52A-Occluder` Red)
- **Occluded window**: `gdi`, `gdi_dib_section`, and `wgc` all returned `center_rgb=(0,0,255)` (`no_occluder=True`, zero red occluder bleed).
- **DXGI on window target** (even with `allow_fallback=true`): failed closed (`dxgi_display_only`).
- **Minimized window** (even with `allow_fallback=true`): `gdi`, `gdi_dib_section`, and `wgc` all failed closed (`window hwnd ... is minimized and cannot be captured`), zero desktop fallback.

### 4. Evidence-Based Default Decision & Next Steps
- **Keep `gdi` as default** for per-RPC plugin spawns: GPU cold initialization (`~50ms` DXGI, `~147–151ms` WGC) dominates one-shot per-RPC process invocations, so defaulting to WGC/DXGI would regress cold latency by 1.3x–3.5x. `gdi_dib_section` is available opt-in for an immediate ~11–15% CPU-side speedup with zero GPU init overhead; `wgc` is available opt-in for GPU/DirectComposition windows where `PrintWindow` may render black; `dxgi` is available opt-in for display captures with dirty/move rect telemetry.
- **Batched local reload (not yet performed)**: No live restart was performed. On the next operator reload (`Ctrl+C` -> `.\scripts\start-stage-gui-input-session.ps1 -Desktop -Terminal -Profile staging-opt`), both STEP-51 (`list_ocr_languages`, `ocr_read`) and STEP-52A (`list_capture_backends`, opt-in `capture_backend` on capture/OCR ops) will activate together.
- **Queued**: STEP-52B (SIMD resize, repeated explicit delta/dirty rects, private image delivery/aggregate retrieval, real Gemini transport measurements), final GUI acceptance, and legacy/virtualized controls.

## STEP-52B1: Bounded SIMD Image Resize Optimization

### 1. Research & Own-vs-Reuse Decision
| Solution | URL | License | Decision | Rationale |
| :--- | :--- | :--- | :--- | :--- |
| `Cykooz/fast_image_resize` (`v6.2.0`) | https://github.com/cykooz/fast_image_resize | MIT OR Apache-2.0 | **Reused** | Pure Rust with runtime AVX2/SSE4.1/NEON SIMD dispatch; tiny dependency footprint (7 small pure-Rust crates locked in `Cargo.lock`, zero C/C++ build scripts, 100% `--locked --offline` compatible); supports `Nearest`, `Box`, `Bilinear`, `CatmullRom`, `Lanczos3` directly on packed `U8x3` (RGB24) buffers; 13x–22x faster than `image-rs/image` on filtered downscales. |
| `image-rs/image` (`imageops::resize`) | https://github.com/image-rs/image | MIT OR Apache-2.0 | Rejected | Scalar resampler is 13x–22x slower than `fast_image_resize` AVX2 for `Bilinear`/`CatmullRom`/`Lanczos3` and pulls broader general-purpose image crate overhead. |
| `chromium/libyuv` | https://chromium.googlesource.com/libyuv/libyuv/+/refs/heads/main/README.chromium | BSD-3-Clause | Rejected | C/C++ library primarily YUV/ARGB-oriented (extra RGB24 conversion), requiring CMake/MSVC native build scripts and `unsafe` FFI bindings that complicate reproducible offline Cargo builds. |

### 2. Implementation (`plugins/windows-gui-read` resize path only)
- Replaced the legacy scalar nearest-neighbor point sampler in `RawRgbImage::downscale_if_needed` (`plugins/windows-gui-read/src/codec.rs`) with SIMD-accelerated `fast_image_resize` (`ResizeFilter`: `nearest`, `box`, `bilinear`, `catmull_rom`, `lanczos3`).
- Added explicit optional `resize_filter` parameter (default `"bilinear"`) to `capture_screen`, `capture_element`, and `ocr_read`, and reported `"resize_filter"` in capture/OCR responses.
- Preserved existing API, default `max_width`/`max_height` semantics, coordinate mapping (`scale_x`/`scale_y`), and `--locked --offline` builds; zero GPU backend, artifact transport, or core/hub changes.

### 3. Benchmark Results (`windows-stage`, `staging-opt`, AVX2 SIMD, JPEG q=80 4:2:0)

#### A. In-Process Resize Quality & Speed Matrix (`N = 15`, PSNR/MAE vs `Lanczos3` reference)
| Workload | Method | Resize p50 / p95 (ms) | JPEG (bytes) | PNG (bytes) | PSNR (dB) | MAE | 1px UI Line Survival |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `4K UI Text -> 1280x720` | `legacy_scalar_nearest` | 3.31 / 3.43 | 205,438 | 5,673 | 14.77 | 18.49 | **0.0%** (40/40 dropped) |
| `4K UI Text -> 1280x720` | `simd_nearest` | **1.01 / 1.23** | 48,871 | 4,801 | 16.10 | 15.83 | 100.0% |
| `4K UI Text -> 1280x720` | `simd_box` | 6.13 / 7.23 | 139,856 | 8,964 | 30.54 | 3.36 | 100.0% |
| `4K UI Text -> 1280x720` | **`simd_bilinear` (default)** | **6.51 / 7.14** | **116,406 (-43.3%)** | 10,097 | **33.84** | 2.57 | **100.0%** |
| `4K UI Text -> 1280x720` | `simd_catmull_rom` | 8.48 / 8.82 | 133,253 | 14,782 | **42.24** | 1.02 | 100.0% |
| `4K UI Text -> 1280x720` | `simd_lanczos3` | 9.67 / 9.82 | 138,122 | 18,037 | ref | 0.00 | 100.0% |
| `4K Photo -> 1280x720` | `legacy_scalar_nearest` / `simd_nearest` | 3.32 / **0.95** | 28,335 / 28,448 | 419.7K / 418.9K | 51.91 / 64.84 | 0.40 / 0.02 | — |
| `4K Photo -> 1280x720` | `simd_bilinear` / `simd_catmull_rom` | 6.41 / 8.33 | 28,421 / 28,429 | 448.3K / 448.2K | **84.33 / 89.85** | 0.00 / 0.00 | — |
| `4K Live DISPLAY2 (120 DPI) -> 1280x720` | `legacy_scalar_nearest` | 3.32 / 3.42 | 108,371 (4 ch) | 152,876 | 23.44 | 4.19 | — |
| `4K Live DISPLAY2 (120 DPI) -> 1280x720` | `simd_nearest` | **1.03 / 1.15** | 104,899 (4 ch) | 151,442 | 26.92 | 2.97 | — |
| `4K Live DISPLAY2 (120 DPI) -> 1280x720` | **`simd_bilinear` (default)** | **6.52 / 6.99** | **86,224 (3 ch, -20.4%)** | 236,918 | **36.73** | 1.06 | — |
| `4K Live DISPLAY2 (120 DPI) -> 1280x720` | `simd_catmull_rom` | 8.46 / 8.72 | 92,402 (3 ch, -14.7%) | 291,898 | **43.35** | 0.51 | — |
| `1080p Live DISPLAY1 (96 DPI) -> 1280x720` | `legacy_scalar_nearest` / `simd_bilinear` | 3.21 / 5.98 | 65,857 (3 ch) / **56,455 (2 ch, -14.3%)** | 94.5K / 143.4K | 26.25 / **35.64** | 2.17 / 0.91 | — |
| `1080p Live ChatGPT (120 DPI) -> 1280x720` | `legacy_scalar_nearest` / `simd_bilinear` / `simd_catmull_rom` | 3.21 / 4.56 / **3.84** | 131,248 (5 ch) / **117,207 (4 ch, -10.7%)** / 126,023 (4 ch) | 178.3K / 299.4K / 365.1K | 20.61 / **34.90 / 43.01** | 6.61 / 1.64 / 0.67 | — |

#### B. Cold Per-RPC Subprocess Spawns (`N = 7`, `staging-opt`, Peak Memory)
- **`DISPLAY2` 4K -> `1280x720`**: `nearest` 1ms down / 103ms plug / 101.25 MB / 104.6 KB (4 chunks) | **`bilinear` (default)** 7ms down / 106ms plug / **101.25 MB** (zero extra RAM) / **86.1 KB (3 chunks, -17.7%)** | `catmull_rom` 9ms down / 108ms plug / 101.25 MB / 92.3 KB (3 chunks) | `lanczos3` 10ms down / 109ms plug / 101.24 MB / 97.1 KB (3 chunks).
- **`DISPLAY2` Direct Crop `1600x900 -> 800x450`**: `nearest` 0ms down / 24ms plug / 21.6 MB / 44.7 KB | **`bilinear` (default)** 2ms down / 25ms plug / 25.7 MB / **37.3 KB (-16.6%)** | `catmull_rom` 2ms down / 26ms plug / 25.7 MB / 40.8 KB | `lanczos3` 3ms down / 26ms plug / 25.7 MB / 42.4 KB.

### 4. Evidence-Based Default Decision
- **Default changed from legacy scalar nearest-neighbor to SIMD `bilinear`**: eliminates 1px UI stroke loss (0% -> 100% survival), boosts fidelity by +13.3 to +19.1 dB PSNR on real mixed-DPI UI captures, and shrinks JPEG payloads by 10.7%–20.4% (saving a full 32 KiB artifact chunk on 4K/1080p captures) at ~4.6–6.5ms AVX2 cost and zero peak-memory increase on 4K. Callers can explicitly opt into `"nearest"` (0.8–1.0ms, 3–4x faster than legacy scalar), `"box"`, `"catmull_rom"` (crispest UI text, 3.8–8.5ms), or `"lanczos3"`.
---

## SMH-LIVE-001-STEP-52B2: Real End-to-End Gemini Image-Delivery Analysis & Stateless Unchanged-Frame Short-Circuit (`plugins/windows-gui-read`)

### 1. Pre-Implementation Research (MCP ImageContent, Client Behavior & Accessibility-First Precedents)
| Source / Implementation | URL | License | Key Finding & Decision |
| :--- | :--- | :--- | :--- |
| **MCP `ImageContent` Specification (2025-11-25 / draft)** | https://modelcontextprotocol.io/specification/draft/schema & https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/schema/2025-11-25/schema.ts | MIT | Standardizes `{ type: "image", data: "<base64>", mimeType }`. Verified SMH Hub (`server/src/dashboard/mcp.rs:1921-1934`) already emits spec-compliant `ImageContent` + JSON metadata text block in `read_plugin_image` (aggregating chunks up to 2 MiB on-hub). |
| **MCP Client Image Rendering Discrepancies (`patent.dev`)** | https://patent.dev/model-context-protocol-has-an-image-problem/ | Public article | Documents inconsistent `ImageContent` handling across MCP hosts (stripping image blocks or dumping raw base64 text); warns against assuming every MCP host renders `ImageContent`. |
| **Microsoft Azure Dev Blog (MCP Images & Apps)** | https://techcommunity.microsoft.com/blog/azuredevcommunityblog/beyond-text-returning-images-and-interactive-apps-from-mcp-servers/4535865 | Public article | Confirms `ImageContent` requires explicit host multimodal support. |
| **Playwright MCP & `rod-mcp` Token Cost Analysis** | https://github.com/microsoft/playwright-mcp & https://github.com/aliwatters/rod-mcp/issues/34 | Apache-2.0 / MIT | Base64 returned as text costs ~100k-140k tokens (50-120x more than vision APIs); accessibility snapshots remain the primary default, with images opt-in. |
| **RenderScreenshot Agent Benchmark** | https://renderscreenshot.com/agents | Public benchmark | Median across 26 pages: raw HTML 97,744 tokens, accessibility tree 8,148, visible text 2,066, 1280x800 screenshot 1,334 vision tokens; JPEG/WebP q=80 halves transfer size vs PNG. |
| **`Benni-OS/mcp-forge`** | https://github.com/benni-os/mcp-forge | MIT | Demonstrates bounded delta/unchanged compaction to avoid redundant payloads across repeated observations. |

### 2. Live End-to-End Gemini Provider Verification (`N = 3`, `windows-stage`, `DISPLAY2` crop `x=420, y=60, 800x400`, `direct_region_capture=true`)
*Missing data note*: Provider-internal MCP host/network wall-clock timings are not exposed to the Gemini model runtime; local plugin phase timings (`capture_ms`, `encode_ms`, `plugin_total_ms`), bytes, chunks, RPC counts, and actual provider-visible outputs were recorded directly.

| Path & Format | Trials (`N=3` crop + 1x 4K) | Local Plugin Total (ms) | Encoded Bytes / Chunks | Provider RPCs | Provider-Visible Result in Gemini |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **`read_plugin_image` ? JPEG q=80 4:2:0** | T1 / T2 / T3 (+ 4K) | 9 / 13 / 9 (4K: 198) | 32,576 (1 ch) / 38,253 (2 ch) / 28,301 (1 ch) (4K: 551,821 / 17 ch) | **2** (`capture_screen` + `read_plugin_image`) | **NO image rendered.** Gemini MCP host dropped the `ImageContent` block and delivered only the `type: "text"` JSON metadata (`artifact_id`, `mime_type`, `sha256`, `total_bytes`). |
| **`read_plugin_image` ? JPEG q=80 4:4:4** | T2 / T3 (+ 4K) | 13 / 14 (4K: 200) | 40,152 (2 ch) / 30,202 (1 ch) (4K: 619,677 / 19 ch) | **2** | **NO image rendered.** Same: only JSON metadata text reached Gemini. |
| **`read_plugin_image` ? PNG** | T1 / T2 / T3 (+ 4K) | 19 / 17 / 16 (4K: 240) | 39,592 (2 ch) / 54,559 (2 ch) / 38,186 (2 ch) (4K: 914,679 / 28 ch) | **2** | **NO image rendered.** Same: only JSON metadata text reached Gemini. |
| **`read_plugin_artifact` (32 KiB chunks) ? JPEG & PNG** | T1 / T2 / T3 | same capture | 1-2 chunks | **2-3** (`capture_screen` + 1-2 chunk reads) | **Broken on offset=0** (even for single-chunk 28-32 KiB JPEGs): Gemini's tool-response parser sniffed image MIME and errored (`[A file "result" (image/jpeg|png) could not be opened because it is damaged or malformed]`). Continuation chunks (`offset=32768`) returned raw JSON `data_base64` text (unrenderable, wastes text tokens). |

**Key Architectural Conclusion**:
- SMH Hub's `read_plugin_image` is already spec-compliant and aggregates chunks server-side (zero hub/core changes needed).
- Because the current Gemini MCP host neither renders `ImageContent` blocks into model vision context nor decodes chunked `read_plugin_artifact` image streams, **UIA-first (`inspect_window_text`, `find_element`, `inspect_control_state`, `verify_control_value`, incremental snapshots) + local WinRT OCR (`ocr_read`)** is the only reliable text/state ground truth for Gemini, while `read_plugin_image` remains valuable for MCP hosts that do render `ImageContent` (e.g., Claude Desktop / ChatGPT / vision-capable MCP clients).

### 3. Plugin-Only Optimization Implemented (`plugins/windows-gui-read`)
- Added **stateless, caller-carried repeated-frame unchanged short-circuit** (zero new dependencies ? reuses `sha2`; zero persistent pixel cache; zero watchers; zero hub/core changes):
  - `capture_screen` and `capture_element` now always compute and return deterministic `frame_sha256` (`SHA-256("smh_frame_rgb24_v1:" || width_le || height_le || rgb24_bytes)`) with `timings_ms.hash_ms`.
  - Callers may pass optional `previous_frame_sha256` (strictly validated 64-char hex, case-insensitive) and optional `skip_stage_if_unchanged` (boolean, default `true`).
  - When `frame_sha256 == previous_frame_sha256` and `skip_stage_if_unchanged == true`: skips JPEG/PNG encoding and staging file write, omits `smh_artifact_stage`, and returns `unchanged: true`, `artifact_skipped: true`, `encoded_bytes: 0`, `estimated_artifact_chunks: 0` ? allowing callers to skip the follow-up `read_plugin_image` / `read_plugin_artifact` RPC entirely (**2+ RPCs -> 1 RPC, 0 image bytes transferred**).

### 4. Benchmark Results (`N = 7` cold `staging-opt` subprocess spawns on `windows-stage`)
| Workload | Mode | Unchanged Hits | Wall p50 / p95 (ms) | `hash_ms` p50 | `encode_ms` p50 | Encoded Bytes / Chunks | Staged Files |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `Crop 800x400 JPEG420` | Normal | ? | 27.7 / 38.2 | 3 | 2 | 29,426 / 1 | 1 |
| `Crop 800x400 JPEG420` | **Unchanged short-circuit** | **7/7** | **22.0 / 26.1 (-20.6% / -31.7%)** | 3 | **0** | **0 / 0** | **0** |
| `Crop 800x400 PNG` | Normal | ? | 27.4 / 32.6 | 3 | 5 | 36,309 / 2 | 1 |
| `Crop 800x400 PNG` | **Unchanged short-circuit** | **7/7** | **22.0 / 22.3 (-19.7% / -31.6%)** | 3 | **0** | **0 / 0** | **0** |
| `4K->1280 JPEG420` (full desktop) | Normal vs short-circuit | 0/7 (live chrome/clock) | 133.0 / 253.0 vs 132.1 / 142.8 | 9 | 8 | 125,644 / 4 | 1 |

- Exact-pixel `frame_sha256` delivers clean 100% hit rates and zero false positives on bounded static crops/elements (`capture_element` / `crop_rect_px`), eliminating encoding, disk staging, and the entire follow-up image-fetch RPC. Full-monitor captures with live chrome/clock pixels miss cleanly and stage normally.

---

## SMH-LIVE-001-STEP-53A: Bounded Opt-In Native OCR Preprocessing & Corpus Audit (`plugins/windows-gui-read`)

### 1. Pre-Implementation Research & Antigravity Corpus Audit (Read-Only)
- **Established OCR Preprocessing References**:
  - Microsoft Q&A (`https://learn.microsoft.com/en-us/answers/questions/692284/windows-media-ocr-wont-scan-anything-if-width-and`): documents `Windows.Media.Ocr` silently returning empty results when image width or height falls below ~40 px.
  - Tesseract `ImproveQuality` documentation (`https://tesseract-ocr.github.io/tessdoc/ImproveQuality.html`, Apache-2.0): recommends quiet-zone borders (~10-16 px) around tightly cropped text and rescaling tiny glyphs (~300 DPI / 20-32 px cap height).
  - CJK spacing behavior in `Windows.Media.Ocr` (`https://github.com/KnifeLemon/Filee/blob/main/docs/ENGINES.md`, `https://note.com/mute_quince5942/n/n8bd0581a66fe?hl=en`): `OcrEngine` emits spaces between Japanese characters/tokens, requiring explicit caller-side normalization if desired (never silent in-plugin mutation).
- **Read-Only Audit of Antigravity 60-Crop Synthetic Corpus (`scratch/smh-ocr-bench/corpus`)**:
  - **Root cause of `0/60` raw native OCR**: Every crop (`60/60`) has height `16..27 px` (`under_40_h = 60/60`, `under_40_w = 4/60`, `w = 21..180 px`). All 60 PNGs are valid 8-bit RGBA (`alpha_min = 254`, `alpha_max = 255`); alpha/pixel format was **not** the failure cause. `Windows.Media.Ocr` silently returns 0 lines below its ~40 px minimum dimension.
  - **Timing audit**: Antigravity's `bench_windows_ocr.ps1` invoked `Prepare-Image` (GDI+ `System.Drawing.Bitmap` load + 2x `HighQualityBicubic` + 16 px border + disk PNG save) **before** starting `$sw`, excluding preprocessing from its reported `9.18 ms` warm p50.

### 2. Implementation (`plugins/windows-gui-read` only, zero new crates)
- Reused existing `fast_image_resize` SIMD (`RawRgbImage::resize_exact_simd`) and added `RawRgbImage::sample_corner_rgb` + `RawRgbImage::pad_border_rgb` in `plugins/windows-gui-read/src/codec.rs`.
- Added opt-in parameters to `ocr_read` (`plugins/windows-gui-read/src/ocr.rs`), preserving unchanged defaults (`preprocess_scale = 1.0`, `preprocess_padding_px = 0`, `preprocess_border = "corner"`) and verbatim OCR output (no silent string normalization):
  - `preprocess_scale`: optional float in `1.0..=3.0` (uses caller-selected `resize_filter`).
  - `preprocess_padding_px`: optional integer in `0..=64`.
  - `preprocess_border`: optional `"corner"` (default, samples top-left pixel for light/dark themes), `"white"`, or `"black"`.
  - Fail-closed dimension cap: rejects `scaled + 2*pad > effective_max_dim` (`<= 4096`).
  - Truthful coordinate unmapping (`unmap_preprocessed_rect`): removes padding offset, clamps border bleed, divides by upscale ratio, and maps cleanly into original `bounds_image_px` and physical `bounds_screen_px` (including negative multi-monitor origins).
  - Exposes `"preprocessing"` metadata and `"timings_ms.preprocess_ms"` in `ocr_read` responses.

### 3. Benchmarks on 60-Crop Synthetic Corpus (`staging-opt` Rust `fast_image_resize` + `WinRtOcrBackend`)
- **True cold first-call (decode + 2x CatmullRom + 16 px pad + WinRT OCR)**: **`13.66 ms`** (vs ~60-75 ms in PowerShell GDI+).
- **Unsupported language bucket (`fa_pure`, `mixed_en_fa`, `edge_10` FA = 21 crops)**: `0/21` across all modes (`fa-IR` OCR language pack is not installed on this Windows host).

| Mode (Rust `fast_image_resize` + `WinRtOcrBackend`) | All (60) Exact | Supported (39) Exact / CER | `en_tiny` (10) | `en_dense` (10) | `edge_sup` (9) | `ja_ui` Exact / Explicit JA-Norm (CER) | `prep` p50 (ms) | `ocr` p50 (ms) | Total p50 / p95 (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `raw` (1.0x, pad=0) | 0/60 | 0/39 (1.0000) | 0/10 | 0/10 | 0/9 | 0/10 / 0/10 (1.0000) | 0.00 | 2.80 | 2.86 / 3.29 |
| `pad16_only` (1.0x, pad=16) | 15/60 | 15/39 (0.3296) | 8/10 | 1/10 | 6/9 | 0/10 / 4/10 (0.1170) | 0.01 | 5.57 | 5.63 / 26.10 |
| `scale2x_only_catmull` (2.0x, pad=0) | 10/60 | 10/39 (0.5259) | 2/10 | 2/10 | 6/9 | 0/10 / 5/10 (0.0638) | 0.06 | 5.54 | 5.64 / 23.71 |
| **`scale1.5_pad16_catmull`** | **19/60** | **19/39** (0.2537) | **10/10** | **5/10** | 4/9 | 0/10 / 7/10 (0.0638) | **0.05** | 5.40 | **5.49 / 23.72** |
| **`scale2x_pad16_bilinear`** | 18/60 | 18/39 (0.2463) | 9/10 | 3/10 | **6/9** | 0/10 / 6/10 (0.0745) | **0.09** | 5.45 | 5.60 / 23.58 |
| **`scale2x_pad16_catmull`** | 16/60 | 16/39 (**0.2037**) | 8/10 | 3/10 | 5/9 | 0/10 / **9/10 (0.0106)** | **0.09** | 5.43 | 5.59 / 23.52 |

- In-memory Rust preprocessing adds only **`0.05-0.09 ms`** (vs 1.35-1.70 ms in GDI+ PowerShell) while lifting supported exact matches from `0/39` to `19/39` (`1.5x + 16px pad CatmullRom`, `10/10 en_tiny`, `5/10 en_dense`) and achieving `9/10` explicit JA-normalized (`CER 0.0106`) with lowest overall supported CER (`0.2037`) at `2.0x + 16px pad CatmullRom`.

---

## STEP-54A: Portable OCR Benchmark & Opt-in Read-Only Legacy MSAA Fallback (`plugins/windows-gui-read`)

### 1. Portability Fix (`plugins/windows-gui-read/src/ocr.rs`)
- Removed the hardcoded private absolute path from `bench_step53a_ocr_preprocessing_corpus` and replaced it with explicit caller-provided `SMH_OCR_BENCH_CORPUS_DIR` (documented PowerShell invocation, zero private absolute paths in tracked files).
- Distinguished **exact raw** (`pred_raw == truth_raw`), **trimmed** (`pred_trim == truth_trim`), and **explicit JA-normalized** (`ja_norm`) match counts and CERs separately; kept preprocessing opt-in and zero silent normalization.

### 2. Candidate Review & Research (Own vs. Reuse)
- Reviewed read-only standalone lab `D:\Business\Projects\business-uia-legacy-lab` (`REPORT.md`, `README.md`, `RESEARCH.md`, `DEPENDENCIES.md`, `src/native/mod.rs`, `src/native/msaa.rs`, `examples/native_fixture.rs`, unpublished prototype using `windows 0.61.3` MIT/Apache-2.0).
- Compared `windows-rs` (`Win32::UI::Accessibility`, MIT/Apache-2.0), `uiautomation-rs` (Apache-2.0), `pywinauto` (BSD-3-Clause), `FlaUI` (MIT), and `NVDA` (GPL-2.0-or-later).
- Reused the proven MSAA safety design (`AccessibleObjectFromWindow(OBJID_CLIENT, IID_IAccessible)`, strict raw `HRESULT` `AccessibleChildren`, pre-allocation node caps, pre-name `STATE_SYSTEM_PROTECTED` fail-closed check, count-change & target-identity re-verification) via minimal direct `oleacc`/`oleaut32`/`ole32`/`user32` FFI in `plugins/windows-gui-read/src/msaa.rs` — zero new crate dependencies, keeping `--locked --offline` and `--no-default-features` builds clean.

### 3. Opt-in Read-Only Legacy Fallback (`plugins/windows-gui-read/src/msaa.rs`, `src/step50c.rs`)
- Added opt-in `legacy_mode` (`"off"` default | `"msaa_fallback"` | `"msaa_only"`), optional validated child `control_hwnd` (`control_hwnd == hwnd || IsChild(hwnd, control_hwnd)` under same `expected_pid`), `legacy_max_nodes` (default 64, hard cap 256), and `include_offscreen` (default `false`) to `find_element`.
- Preserves UIA default 100%; `msaa_fallback` only runs after a complete, unredacted UIA `"not_found"` with no `automation_id` or `root_selector`.
- Distinguishes `"unique"`, `"ambiguous"`, `"not_found"`, `"incomplete"` (`redacted_protected`, `node_budget_exceeded`, `call_budget_exceeded`, `name_budget_exceeded`, `timeout_exceeded`, `short_read`, `malformed_*`, `tree_changed_during_scan`, `stale_target`), and `"unsupported"`.
- Never calls `get_accValue` or any mutating MSAA method; never issues actionable UIA snapshot refs for MSAA hits (`ref_unsupported_reason: "msaa_child_id_not_actionable"`); documents cooperative COM deadline caveat (`deadline_caveat`).

### 4. Native Benign Fixture Verification (`staging-opt`)
- Hidden self-owned Win32 popup (`BUTTON`, `LISTBOX` with preselected `"Archive"`, duplicate `LISTBOX`, `ES_PASSWORD` `EDIT`):
  - Selected row `"Archive"`: recovered `Unique` (`ListItem`, `is_selected: true`, `msaa_child_id: 1`).
  - Absent row: `NotFound` (0 false positives); duplicate rows: `Ambiguous(2)`.
  - `ES_PASSWORD` control: fail-closed `Incomplete("redacted_protected")` with `redacted_password_nodes: 1`, `name_bytes_read: 0`.
  - Node cap & wrong PID: rejected fail-closed (`node_budget_exceeded`, `stale_target`).
- Native repeated latency (`bench_step54a_native_msaa_latency`, N=31, `staging-opt`):
  - Hidden `LISTBOX` selected row: **`p50 = 0.833 ms`**, **`p95 = 1.234 ms`**.
  - Hidden `BUTTON`: **`p50 = 0.167 ms`**, **`p95 = 0.190 ms`**.

---

## STEP-55A: Final Windows GUI Correctness Audit & Bounded Regressions (`plugins/windows-gui-read`)

### 1. Concrete Bugs Found & Fixed
1. **Unsupported MSAA role conflated with absence (`src/msaa.rs`)**: `map_msaa_role` supports 11 standard roles (`Window`, `Pane`, `MenuItem`, `List`, `ListItem`, `TabItem`, `Text`, `Edit`, `Button`, `CheckBox`, `RadioButton`). Previously, querying an unmapped role (e.g. `ComboBox`, `TreeItem`) scanned and returned `NotFound`. Fixed with `is_supported_msaa_role` pre-check returning `MsaaOutcome::Unsupported { reason: "unsupported_msaa_role(<role>)" }` with 0 COM calls.
2. **Silent ignored `control_hwnd` when `legacy_mode == "off"` (`src/step50c.rs`)**: Passing a distinct `control_hwnd` with default UIA-only `legacy_mode: "off"` was previously silently ignored. Fixed to return an explicit validation error (`control_hwnd is only supported when legacy_mode is 'msaa_fallback' or 'msaa_only'`).
3. **`redacted_protected` partial match leakage (`src/msaa.rs`)**: If an earlier child matched before a `STATE_SYSTEM_PROTECTED` sibling, `Incomplete("redacted_protected")` retained `partial_matches` in `candidates`. Fixed to clear `partial_matches` on `redacted_protected` so redacted containers emit zero candidate labels.
4. **Honest Chromium/Electron sparse-tree diagnostic (`src/step50c.rs`)**: `find_element` now emits `sparse_tree_warning: "zero_descendants_observed_view_may_be_unmaterialized"` when `status == "not_found"` and `total_descendants == 0` (zero automatic retries, zero background watchers; caller decides whether to perform a fresh re-read or opt into `msaa_fallback`).

### 2. Verified Invariants & Virtualization Boundary
- **MSAA `VARIANT` ownership**: `RawVariant` (`24` bytes on x64, `16` bytes on x86) clears owned `IDispatch`/`BSTR` via `VariantClear` on `Drop` (including partial `S_FALSE` / early return); `QueryInterface` into `ComObj` owns its own `IAccessible` ref released once on `Drop` (zero double-release or leak).
- **Protected-before-name & non-actionable refs**: `get_accState` (`STATE_SYSTEM_PROTECTED`) runs before `get_accRole`/`get_accName`; `get_accValue` is never called; MSAA hits never mint actionable UIA snapshot refs (`ref_unsupported_reason: "msaa_child_id_not_actionable"`).
- **Virtualized controls**: Confirmed against `business-uia-legacy-lab` that native `SysListView32` (`LVS_OWNERDATA`) returns `Unsupported` for `ItemContainer::FindItemByProperty` and positive `ItemContainer`/`Realize`/`ScrollIntoView` evidence is mock-only. `windows_gui_read` claims zero native virtualized-item support and performs zero implicit `Realize` or scroll.
- **Capture/codec untouched**: Zero changes to `codec.rs`, `gpu_capture.rs`, or capture paths (reserved for Antigravity's mixed-DPI investigation).

---

## STEP-56A: Bounded Target-Window Screenshot Geometry & Fidelity Correction (`plugins/windows-gui-read`)

### 1. Own-vs-Reuse Decision
- Kept `windows-rs` (`0.61`, MIT/Apache-2.0, already optional under `gpu-capture`) for WGC/D3D11/WinRT.
- Did **not** adopt `windows-capture` (MIT) or `xcap` (Apache-2.0): neither provides explicit physical-coordinate uncertainty/DPI-virtualization diagnostics or fail-closed target isolation, and `DWMWA_EXTENDED_FRAME_BOUNDS` must not be blindly used as `PrintWindow` bitmap origin.
- Added lightweight dynamic Win32 FFI (`dwmapi.dll!DwmGetWindowAttribute(DWMWA_EXTENDED_FRAME_BOUNDS)` and `user32.dll!GetWindowDpiAwarenessContext` / `GetAwarenessFromDpiAwarenessContext`) in `src/win32.rs` so both default (`gpu-capture`) and `--no-default-features` offline-locked builds remain dependency-free.

### 2. Geometry, Coordinate Mapping & Contract Fixes
1. **Explicit `WindowGeometryMeta` (`src/win32.rs`, `src/main.rs`)**:
   - **GDI / `gdi_dib_section` (`PrintWindow`)**: Keeps `GetWindowRect` as `bitmap_origin_source: "get_window_rect"` (never shifts origin to DWM or crops black pixels) while also recording `dwm_extended_frame_bounds_px`, `window_dpi`, `monitor_dpi`, `dpi_awareness`, and `dpi_virtualized`.
   - **DPI-virtualized GDI windows** (e.g. `unaware` on >96 DPI display or `system_aware` on mismatched-DPI display): `capture_screen` (uncropped) flags `coordinate_mapping.status: "uncertain_dpi_virtualized_gdi"`, `reliable: false`, `recommended_backend: "wgc"`. Cropped `capture_screen`, `capture_element`, and `ocr_read` (`window`/`element`) fail closed (`physical_coordinate_mapping_unsupported`) recommending explicit `capture_backend='wgc'` instead of mislabeling physical coordinates.
   - **WGC (`CreateForWindow`) (`src/gpu_capture.rs`)**: Reconciles actual WGC frame size against `DWMWA_EXTENDED_FRAME_BOUNDS` (within ?2px rounding tolerance) and sets `target_bounds_px` / `origin_screen_px` to the validated visible DWM origin (`bitmap_origin_source: "dwm_extended_frame_bounds"`), including negative monitor origins; fails closed as `uncertain_size_mismatch` if frame size matches neither DWM nor `GetWindowRect`.
   - **`capture_element` / `ocr_read` (`src/step50c.rs`, `src/ocr.rs`)**: Clamps padded element crops to visible DWM bounds under WGC and fails closed on unverified physical mapping.
2. **Parameter clarity & fidelity guidance (`src/gpu_capture.rs`)**:
   - Rejects ambiguous `"backend"` request parameter across `capture_screen`, `capture_element`, and `ocr_read` with explicit error pointing to `capture_backend`.
   - `list_capture_backends` exposes `request_parameter: "capture_backend"`, `rejected_aliases: ["backend"]`, and balanced `fidelity_guidance` (keeping `gdi` default and same-scope fallback constraints without claiming GDI missing text is universal or WGC avoids every OS capture limitation).
---

## STEP-60A — Virtualized UIA Controls & GUI Acceptance Verification (`dev/agent-comm-orchestration`)

### Research & Own-vs-Reuse Decision
- **Microsoft UIA SDK & Learn**: Verified against Windows SDK `10.0.26100.0\um\UIAutomationClient.h` (`UIA_ItemContainerPatternId = 10019`, `IID_IUIAutomationItemContainerPattern = c690fdb2-27a8-423c-812d-429773c9084e`, vtable slot 3 `FindItemByProperty`; `UIA_VirtualizedItemPatternId = 10020`, `IID_IUIAutomationVirtualizedItemPattern = 6ba3d7a6-04cf-4f11-8793-a8d1cde9969f`, vtable slot 3 `Realize`; `UIA_E_ELEMENTNOTAVAILABLE = 0x80040201`).
- **Own vs Reuse**: Reused our existing shared `crates/windows-uia-patterns` crate with SDK-verified COM vtable slots (zero new dependencies; preserves `--locked --offline` and `--no-default-features`). Did **not** adopt FlaUI (MIT, C#/.NET; `ItemRealizer` mutates scroll state in a loop across all items, violating SMH's no-implicit-mutate-on-read rule), pywinauto (BSD-3-Clause, Python/comtypes runtime), or `microsoft/WinAppCli` (MIT preview CLI, not an embeddable bounded Rust plugin library).

### Bounded Capability Added (Strict Read/Mutate Separation)
1. **`crates/windows-uia-patterns/src/lib.rs`**: Added SDK-verified `ItemContainerPattern` / `VirtualizedItemPattern` constants, `UIA_E_ELEMENTNOTAVAILABLE`, `is_virtualized_placeholder_pw_redacted` (fail-closed password guard accommodating WPF `ItemAutomationPeer`'s `UIA_E_ELEMENTNOTAVAILABLE` on unrealized placeholders only when `VirtualizedItemPattern` is confirmed supported), `find_item_by_string_property` (read-only), and `invoke_realize_virtualized_item`.
2. **`plugins/windows-gui-read`** (strictly read-only, **never** calls `Realize()` or scrolls):
   - `inspect_control_state` now reports `patterns.item_container` and `patterns.virtualized_item`.
   - `find_element` adds opt-in `virtualized_lookup: bool` (default `false`; requires explicit `root` container selector + exact `selector.name` or `selector.automation_id`; forbids `legacy_mode: "msaa_only"`). Runs only when materialized UIA search returns `not_found`, probes for ambiguity via a second `FindItemByProperty` call, enforces fail-closed password redaction, and returns `status: "virtualized_placeholder"`, `actionable: false`, `realize_required: true`, `ref: null`, `ref_unsupported_reason: "virtualized_placeholder_requires_explicit_realize"`.
3. **`plugins/windows-gui-input`** (explicit caller-requested mutation):
   - Added `uia_realize_item` (in `plugin.json`, `uia.rs`, `backend.rs`, `win32.rs`, `mock.rs`, `main.rs`, and `scripts/start-stage-gui-input-session.ps1`). Requires `target: {hwnd, expected_pid}`, `container_selector`, and exact `selector.name` or `selector.automation_id`. Enforces unique container + unique item + fail-closed password check before and after `Realize()` + `pre_mutate_recheck()`, invokes a single `VirtualizedItemPattern::Realize()` (or reports `already_materialized: true, mutated: false`), and reports post-realization `is_offscreen_after`, `bounds_after_px`, and `supports_scroll_item_after` with no auto-scroll or click/focus fallback.

### Live Native Fixture Acceptance Matrix (`staging-opt`, non-activating own fixtures only)
| Case | Fixture | Result | Wall Latency |
|---|---|---|---|
| `inspect_control_state` on `VirtualList500` | WPF 500-item virtualized `ListBox` | `item_container.supported=true`, `scroll.supported=true`, `virtualized_item.supported=false` | 188.57 ms |
| `find_element` (`RowItem_0450`, default) | WPF virtualized `ListBox` | `status: "not_found"` | 119.77 ms |
| `find_element` (`RowItem_0450`, `virtualized_lookup: true`, `include_ref: true`) | WPF virtualized `ListBox` | `status: "virtualized_placeholder"`, `actionable: false`, `realize_required: true`, `ref: null` | 152.78 ms |
| Read-only proof (`find_element` default immediately after) | WPF virtualized `ListBox` | Still `status: "not_found"` (zero implicit `Realize()`) | 95.44 ms |
| Ambiguous virtualized item (`DupItem` x2) | WPF virtualized `ListBox` | `status: "ambiguous"`, `match_count: 2` | 158.95 ms |
| Missing virtualized item (`NoSuchRow_9999`) | WPF virtualized `ListBox` | `status: "not_found"` | 172.37 ms |
| Target isolation (wrong `expected_pid`) | WPF fixture | Failed closed (`pid mismatch`) | 12.22 ms |
| Explicit `uia_realize_item` (`RowItem_0450`) | WPF virtualized `ListBox` | `realized: true`, `mutated: true`, `supports_scroll_item_after: true`, `bounds_after_px: 481x25` | 133.14 ms |
| Explicit `uia_scroll_into_view` (`ListItem`, `RowItem_0450`) | WPF virtualized `ListBox` | `ok: true`, `is_offscreen_after: false`, `bounds_after_px: 481x25` | 106.30 ms |
| UIA vs OCR (`BannerText`: `SMH60A-VERIFY-7319`) | WPF fixture | UIA exact (`SMH60A-VERIFY-7319`, 99.32 ms) vs OCR misread `I` as `l` (`SMH60A-VERlFY-7319`, 48.37 ms) | 99.32 ms vs 48.37 ms |
| Owner-drawn `ListBox` (`LegacyBeta`) UIA / MSAA fallback / MSAA-only | WinForms `OwnerDrawFixed` | UIA `unique` (131.89 ms), `msaa_fallback` `unique` (127.46 ms), `msaa_only` `not_found` (25.11 ms) | 25.11–131.89 ms |
| `capture_element` GDI vs WGC (`OwnerDrawList` on `DISPLAY1`) | WinForms `OwnerDrawFixed` | Both `ok: true` | 123.07 ms (GDI) / 278.25 ms (WGC) |

### Remaining Provider Limits & Reload Notice
- **Provider limits**:
  - Containers that do **not** implement `IUIAutomationItemContainerPattern` (e.g., Chromium/Electron virtual scrollers, custom canvas/WebGL lists, Win32 owner-data `LVS_OWNERDATA` without UIA `ItemContainer` provider) return `status: "unsupported"` (`container_does_not_support_item_container_pattern`) rather than silently scrolling.
  - WPF `ItemsControl` deduplicates `ItemAutomationPeer` by CLR object reference; duplicate interned string literals share one peer in WPF's provider, whereas distinct item objects (`ListBoxItem`/view-models) are detected as `ambiguous`.
  - WinForms `OwnerDrawFixed` `ListBox` items are exposed by Win32 UIA proxy but not by root-HWND MSAA walk unless the control implements custom `AccessibleObject` children.
- **Activation / Reload Needed**: No live staging restart was performed. Activating `uia_realize_item` requires a local manifest reload/restart of `windows_gui_input`; activating `virtualized_lookup` and `item_container`/`virtualized_item` pattern inspection requires a `windows_gui_read` binary reload/restart.
