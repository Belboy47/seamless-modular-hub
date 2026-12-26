# Provider-Neutral Human-Like AI Handoff Guide (Windows Desktop)

This guide documents how an external AI agent uses existing SMH Windows GUI and clipboard primitives to hand off a message to another AI application on the user's Windows desktop?acting like a normal user who copies a composed message, focuses the right conversation, pastes, verifies, submits once, and stops.

## Absolute Architectural Rule

**SMH is strictly a passive connectivity and tool layer.**

- SMH **never** reasons, composes messages, selects AI recipients or conversations, interprets UI content, or stores semantic conversation context.
- SMH **never** runs a background clipboard monitor, UI watcher, polling loop, auto-paster, or handoff scheduler.
- Real AI turns decide what to send, verify visual evidence before every mutating step, and decide when to stop.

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

## Step-by-Step Human-Like Handoff Procedure

1. **Verify session readiness:** Call `windows_gui_input/session_status` and confirm `scope == "desktop"`, `native_session_valid == true`, `stop_engaged == false`, and sufficient `remaining_secs`.
2. **Rediscover target window fresh:** Call `windows_gui_read/list_windows` to obtain the current `hwnd`, `pid`, `title`, and physical `bounds_px` of the target AI application. Never rely on stale HWNDs or cached coordinates from earlier turns.
3. **Visually verify destination before any input:** Call `windows_gui_read/capture_screen` (`target_type: "window"`, `hwnd`, `format: "jpeg"`) and inspect the image to confirm all four preconditions:
   - The intended AI application is shown.
   - The exact target conversation title and visible recent context match the intended thread.
   - The receiving AI is **idle** (not currently streaming or generating).
   - The message composer is **empty**.
   - *Fail closed:* If any precondition is not visually verified, stop and report without pasting or retrying blindly.
4. **Place message on the Windows clipboard:** Compose the message internally, then call `windows_gui_input/set_clipboard_text` with the exact Unicode/multiline text (do not type long messages character by character with `type_text`).
5. **Focus window, focus composer, and paste:**
   - Call `windows_gui_input/focus_window` (`hwnd`, `expected_pid`).
   - Click inside the verified empty composer coordinates with `windows_gui_input/mouse_click` (`button: "left"`, physical screen coordinates mapped from `target_bounds_px`).
   - Paste with `windows_gui_input/key_press` (`key: "v"`, `modifiers: ["ctrl"]`).
6. **Visually verify the pasted draft:** Capture the window again (`windows_gui_read/capture_screen`) and confirm the intended text appears accurately in the composer before submitting.
7. **Submit once via normal UI:** Send the message once using `windows_gui_input/key_press` (`key: "enter"`) or a single `mouse_click` on the visible Send button (depending on the target app's submit behavior).
8. **Visually verify actual submission:** Capture the window once more (`windows_gui_read/capture_screen`) and confirm the submitted message appears in the conversation transcript and the composer is cleared (or the receiving AI has begun responding).
9. **End the sender turn immediately:** Stop all further tool calls and end the turn. Do not poll for the receiving AI's reply, loop, or schedule follow-up checks.

## Gemini MCP Image-Materialization Limitation & Private Workaround

Some MCP client bridges (including Gemini's MCP connector) strip or omit `ImageContent` from `read_plugin_image` (returning only text metadata) and may sniff `image/jpeg` magic bytes (`FF D8`) when `read_plugin_artifact` starts at `offset: 0`, causing the bridge to reject the JSON wrapper as a malformed image.

Supported workaround using only standard `read_plugin_artifact`:
1. Capture the target window at a compact resolution (e.g., `format: "jpeg"`, `max_width: 480`?`800`, `quality: 45`?`60`).
2. Read the first 2 bytes separately (`offset: 0`, `max_bytes: 2` ? base64 `"/9g="`), which bypasses the bridge's JPEG magic sniffer.
3. Read the remaining bytes starting at `offset: 2` in bounded chunks until `eof: true`.
4. Verify each chunk's `chunk_sha256` and the reconstructed file's full `artifact_sha256` in the AI's private sandbox, then inspect the reconstructed JPEG using the AI's native image viewer before issuing any GUI input.
