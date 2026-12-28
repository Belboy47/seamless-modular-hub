# Windows GUI Input Plugin (`windows_gui_input`)

`windows_gui_input` is a separate, **default-disabled**, Windows-first external SMH plugin for authorized interactive mouse and keyboard control on a single explicitly targeted foreground window.

It is strictly separated from `windows_gui_read`: enabling or granting `windows_gui_read` never grants `windows_gui_input`, and `windows_gui_input` never modifies `windows_gui_read` permissions.

## Authorization & Local Operator Consent Model (4-Layer Fail-Closed)

Remote agents cannot silently enable `windows_gui_input` or expand its scope. Every mutating operation requires all four independent gates to be explicitly satisfied, and authorization is rechecked on every operation (and mid-operation before each injected step):

1. **Local device opt-in (client CLI):** `plugin.json` ships with `"default_enabled": false`. The local operator must explicitly launch `smh-client` with `--enable-plugin windows_gui_input`.
2. **Local operator session consent & visible stop control (host environment, fail-closed):**
   - Any malformed, zero, expired, or inaccessible configured control (`SMH_GUI_INPUT_CONSENT`, `SMH_GUI_INPUT_STOP`, `SMH_GUI_INPUT_STOP_FILE`, `SMH_GUI_INPUT_EXPIRES_AT`, `SMH_GUI_INPUT_ALLOWED_HWND`, `SMH_GUI_INPUT_ALLOWED_PID`, `SMH_GUI_INPUT_ALLOW_NATIVE`) fails closed immediately rather than being ignored.
   - `SMH_GUI_INPUT_CONSENT=1` must be set locally by the operator to authorize an active input session.
   - `SMH_GUI_INPUT_STOP=1` immediately halts all mutating operations.
   - `SMH_GUI_INPUT_STOP_FILE=<path>`: must point to a file inside an existing, accessible parent directory (not a directory itself). If the file exists on disk, every operation (and every mid-operation step) fails closed immediately without restarting `smh-client`.
   - `SMH_GUI_INPUT_EXPIRES_AT=<unix_epoch_seconds>`: finite future session expiration timestamp checked before each operation and mid-operation step.
   - `SMH_GUI_INPUT_ALLOWED_HWND=<hwnd>` and `SMH_GUI_INPUT_ALLOWED_PID=<pid>`: local window/process pinning.
   - **Mandatory native session controls:** For native execution (`SMH_GUI_INPUT_ALLOW_NATIVE=1` or real Windows backend), ALL of the following are strictly required: `SMH_GUI_INPUT_CONSENT=1`, **BOTH** nonzero `SMH_GUI_INPUT_ALLOWED_HWND` and nonzero `SMH_GUI_INPUT_ALLOWED_PID`, **either** a local owner-bound session (`SMH_GUI_INPUT_SESSION_OWNER_FILE`: JSON `version=1`, `mode="owner_bound"`, positive `owner_pid`, positive `owner_creation_time_100ns`) **or** a short finite future timed expiry (`SMH_GUI_INPUT_EXPIRES_AT` / `SMH_GUI_INPUT_EXPIRES_FROM_NOW_SECS`, at most `1800` seconds / 30 minutes ahead — combining owner-bound and timed expiry env vars is rejected), and a usable `SMH_GUI_INPUT_STOP_FILE` path. Active native operations emit a visible non-sensitive session banner to local `stderr` (`[windows_gui_input] LOCAL NATIVE SESSION ACTIVE: ...`) showing the pinned target, remaining TTL, and stop-file path. Remote callers cannot enable, modify, or extend any of these controls.
3. **Hub plugin policy:** `server/src/dashboard/plugins.rs::requires_explicit_opt_in` matches all `windows_gui_*` plugins. Hub policy defaults to **disabled** (`false`) and must be explicitly toggled on via `/plugins/toggle`.
4. **Explicit integration ACL (no wildcard bypass):** The calling integration must explicitly list **both** the target `device_id` (in `allowed_devices`) **and** `windows_gui_input` (in `allowed_plugins`). Legacy empty `allowed_devices` or `allowed_plugins` wildcards are rejected for `windows_gui_*` plugins.

## Native Win32 `SendInput` Target-Fencing Limitation (Gated Off by Default)

Win32 `SendInput` injects events into the shared interactive desktop input queue rather than into a kernel-isolated per-window channel. Even though the plugin verifies foreground identity (`GetForegroundWindow == hwnd`, `GetWindowThreadProcessId == expected_pid`, visibility, non-minimized, enabled, non-elevated/UIPI, optional title/class/bounds) AND—immediately before every pointer click/scroll step—verifies fresh window geometry, actual cursor position (`GetCursorPos`), and hit target (`WindowFromPoint` / `GetAncestor(GA_ROOT)` + PID belonging to the pinned window or a permitted child), a microsecond focus or z-order race between verification and kernel dispatch cannot be eliminated purely in user-mode Win32.

Because atomic kernel-level target confinement cannot be guaranteed with `SendInput`:
- **Actual native `SendInput` execution remains gated OFF by default.** Calling mutating operations against the native Windows backend returns an explicit `native Win32 SendInput execution is gated off by default` error unless the local operator explicitly sets `SMH_GUI_INPUT_ALLOW_NATIVE=1` along with all mandatory native session controls.
- Intended first live use is strictly restricted to an operator-supervised, isolated, non-elevated benign window.
- Synthetic testing uses `SMH_WINDOWS_GUI_INPUT_MOCK=1`, which never calls Win32 `SendInput`.
- The plugin never attempts to bypass UIPI, secure/locked desktops (`OpenInputDesktop` fails closed), elevated windows (`TokenElevation` fails closed), or OS session protections.

## Protocol & Operations

All operations run over the existing SMH external plugin stdio JSON-RPC path (`call_plugin_tool`, plugin `windows_gui_input`).

### Common Target Envelope (`target`, required for all mutating ops)
- `hwnd` (u64, required): target window handle (matches `windows_gui_read` `list_windows` `hwnd`).
- `expected_pid` (u32, required): expected owning process ID (matches `windows_gui_read` `pid`).
- `expected_title` (string, optional): exact window title match.
- `expected_class` (string, optional): exact window class match.
- `expected_bounds_px` (`{x, y, width, height}`, optional): exact physical-pixel bounds match.

### Operations
1. `session_status` (read-only): Reports backend mode (`mock` / `windows_native` / `unsupported`), whether `native_execution_allowed` is enabled, local consent/stop/expiry/pinning status, and active policy bounds.
2. `mouse_move`: Moves the pointer inside the verified target window.
   - `coord_space`: `"window_relative"` (default) or `"screen_physical"` (compatible with `windows_gui_read` physical-pixel geometry; Per-Monitor V2 DPI aware).
   - `x`, `y` (i32): checked arithmetic; must fall strictly within the target window's physical-pixel bounds `[x, x + width)` and `[y, y + height)`.
3. `mouse_click`: Moves to `(x, y)` inside the target window and clicks `button` (`"left"`, `"right"`, `"middle"`), `clicks` (`1..=2`), `hold_ms` (`0..=500`), `delay_ms` (`0..=50`).
4. `mouse_scroll`: Moves to `(x, y)` inside the target window and scrolls `delta_x` / `delta_y` (`-1200..=1200`, at least one non-zero).
5. `key_press`: Presses an allowlisted `key` (letters `a-z`, digits `0-9`, `enter`, `tab`, `escape`, `backspace`, `delete`, `space`, arrows, `home`, `end`, `pageup`, `pagedown`, `insert`, `f1..f12`, punctuation) with optional `modifiers` (`ctrl`, `shift`, `alt`, max `3`), `repeat` (`1..=10`), `hold_ms` (`0..=500`), `delay_ms` (`0..=50`).
   - **Blocked keys/shortcuts:** `Win`/`Meta`/`Super` modifiers and OS/session shortcuts (`Ctrl+Alt+Delete`, `Ctrl+Shift+Escape`, `Ctrl+Escape`) are always rejected. In default `window` scope, `Alt+Tab` and `Alt+F4` are also rejected; in explicit `SMH_GUI_INPUT_SCOPE=desktop`, ordinary window switching (`Alt+Tab`) and closing (`Alt+F4`) are allowed.
6. `type_text`: Enters bounded Unicode text (`1..=256` chars, `delay_ms` `0..=50`, rejects disallowed control characters except `\t` and `\n`).

### Hard Safety Limits & Guaranteed Release
- `MAX_TEXT_CHARS = 256`, `MAX_KEY_REPEAT = 10`, `MAX_CLICKS = 2`, `MAX_HOLD_MS = 500`, `MAX_DELAY_MS = 50`, `MAX_OP_DURATION_MS = 5000`, `MAX_SCROLL_DELTA = 1200`, `MAX_EVENTS_PER_OP = 512`, `MAX_MODIFIERS = 3`.
- **HoldTracker cleanup:** Every pressed mouse button, modifier, virtual key, or Unicode key is tracked in a LIFO `HoldTracker`. If any mid-operation injection fails, target focus changes, or the operator stop file appears, all currently held buttons/keys are released in reverse order before returning the error.
- **No sensitive payload logging:** Typed text is never echoed in plugin responses, error messages, stderr/stdout, or hub audit records (`invoke_device_rpc` logs only requester, op, device, status, and short summary — never `args`).
- **Explicitly absent capabilities:** No global/unattended input, no background window input, no arbitrary script/shell execution, no unconsented/window-scoped clipboard read/write (`set_clipboard_text`/`get_clipboard_text` require explicit `SMH_GUI_INPUT_SCOPE=desktop`), no screenshot payloads, and no secure desktop / elevated window / UIPI bypass.

## Operator-Approved Benign-Window Staging Prerequisites (Read + Input Together)

Before any live staging run combining `windows_gui_read` and `windows_gui_input`:
1. Complete the STEP-03 isolated staging baseline (core hub + device connectivity + ACL/audit verification).
2. Prepare a dedicated, non-elevated, benign test window (e.g., an empty Notepad or scratch pad window with no private content) on the isolated staging host and note its `hwnd` and `pid`.
3. Launch `smh-client` locally with explicit opt-in for both plugins (`--enable-plugin windows_gui_read --enable-plugin windows_gui_input`), `SMH_GUI_INPUT_CONSENT=1`, a short `SMH_GUI_INPUT_EXPIRES_AT`, `SMH_GUI_INPUT_ALLOWED_HWND` / `SMH_GUI_INPUT_ALLOWED_PID` pinned to the benign window, a pre-agreed `SMH_GUI_INPUT_STOP_FILE` path for instant local kill-switch testing, and (only when explicitly testing live native input) `SMH_GUI_INPUT_ALLOW_NATIVE=1`.
4. Enable both `windows_gui_read` and `windows_gui_input` via hub `/plugins/toggle`, and configure an explicit staging integration ACL naming both the staging `device_id` and both plugin names.
5. Validate in order: `list_windows` -> `capture_screen` + `read_plugin_image` on the benign window -> `session_status` -> `mouse_move` / `mouse_click` / `type_text` on the pinned benign window -> touch `SMH_GUI_INPUT_STOP_FILE` and confirm immediate fail-closed denial -> revoke ACL / disable hub toggle and confirm denial -> clean up staging config and stop `smh-client`.

## Session Consent Lifetime (`owner_bound` vs. Timed) & Scope

- **`SMH_GUI_INPUT_SCOPE=window|desktop`:** Default window-scoped sessions pin input to a single target (`hwnd` + `expected_pid`). Desktop-scoped operations (`set_clipboard_text`, `get_clipboard_text`, multi-monitor `mouse_drag`) require explicit `SMH_GUI_INPUT_SCOPE=desktop`.
- **Session Lifetime:** In addition to legacy timed sessions (`SMH_GUI_INPUT_EXPIRES_AT`, max `1800 s` ahead), the default **`owner_bound`** lifetime binds session validity to a local owner file (`SMH_GUI_INPUT_SESSION_OWNER_FILE`), failing closed immediately when the file is removed or unreadable.
- **No Automatic Retries:** Every mutating operation re-verifies consent, stop control, expiry/owner file, and target identity on each step. Failures return structured errors/status (`tx_busy`, `session_denied`, stop/mismatch) without hidden automatic retries.

## Complete Operation Table (21 Operations)

| Operation | Category | Summary |
|---|---|---|
| `session_status` | Read-only | Reports backend mode, native gate state, consent/stop/expiry/pinning status, and policy bounds. |
| `focus_window` | Window | Activates the pinned target window (session-global). |
| `mouse_move` | Pointer | Moves cursor within verified target bounds (`window_relative` or `screen_physical`). |
| `mouse_click` | Pointer | Clicks inside verified target bounds (`left`/`right`/`middle`, `1..=2` clicks). |
| `mouse_drag` | Pointer | Two-point window-relative or multi-point path drag with `HoldTracker` release on error. |
| `mouse_scroll` | Pointer | Scrolls inside verified target bounds (`delta_x`/`delta_y` in `-1200..=1200`). |
| `key_press` | Keyboard | Presses allowlisted key with up to 3 modifiers (OS/session shortcuts blocked). |
| `type_text` | Keyboard | Enters bounded Unicode text (`1..=256` chars; never echoed in logs/responses). |
| `set_clipboard_text` | Clipboard | Desktop-scoped only; rejects embedded NUL and oversized payloads; never echoes text. |
| `get_clipboard_text` | Clipboard | Desktop-scoped only; returns current clipboard text (`has_text`, `text`, `utf8_bytes`). |
| `input_batch` | Batch | Runs a bounded sequence of input operations with fail-closed validation. |
| `guarded_batch` | Batch | Guarded batch with optional `use_tx_mutex`, `tx_mutex_scope` (`"session"`/`"target"`), `tx_mutex_timeout_ms`. |
| `uia_set_value` | UIA Action | Sets value on non-password writable control without echoing raw value. |
| `uia_invoke` | UIA Action | Invokes enabled UIA button/control. |
| `uia_toggle` | UIA Action | Toggles enabled UIA checkbox/toggle control. |
| `uia_select` | UIA Action | Selects UIA SelectionItem control (e.g., radio button). |
| `uia_expand_collapse` | UIA Action | Expands or collapses ComboBox/TreeItem (`action: "expand"|"collapse"`). |
| `uia_scroll` | UIA Action | Scrolls ScrollPattern control (`horizontal_amount`/`vertical_amount`). |
| `uia_scroll_into_view` | UIA Action | Scrolls offscreen ScrollItemPattern control into view. |
| `uia_set_range_value` | UIA Action | Sets numeric value on writable RangeValuePattern control (e.g., Slider). |
| `uia_realize_item` | UIA Action | Realizes virtualized item via `container_selector` + `selector`. |

### `guarded_batch` Transaction Mutex Metadata

- Request params (`plugins/windows-gui-input/src/guarded_batch.rs`): `use_tx_mutex` (default `false`), `tx_mutex_scope` (`"session"` -> `Local\smh_gui_tx_session`, or `"target"`), `tx_mutex_timeout_ms`.
- Response fields: `tx_mutex_scope`, `tx_mutex_acquired`, `tx_mutex_name` (when acquired). Fails closed with `tx_busy` or `session_denied`.
- `tx_mutex_scope: "target"` is rejected for session-global ops (`focus_window`, `set_clipboard_text`, `key_press`, `mouse_click`).

## Deadlines, Mock Flags & Evidence Limits

- **Deadline Hierarchy (Staging Launcher):** The development launcher sets the client plugin timeout to 35,000 ms for GUI-only sessions or 50,000 ms with -Terminal; configure the isolated hub separately with SMH_RPC_TIMEOUT_MS=40000 or 55000 respectively. The maximum guarded_batch budget is 30,000 ms. Server idle timeout is 60,000 ms. Explicit shorter plugin timeouts require proportionately shorter operation deadlines. For terminal mode, request run_command <=45,000 ms at the default 50,000 ms plugin timeout to leave completion/reap margin; use start_job for longer operations. Do not confuse these settings with unchanged standalone defaults (hub 5,000 ms; client 15,000 ms).
- **Verified Mock Flags:** Use `SMH_WINDOWS_GUI_INPUT_MOCK=1`. All harness flags (`--include-proposed`, `--include-extra-input-e2e`, `--include-uia-input-e2e`, `--check-only`) default OFF with strict `allow_abbrev=False`.
- **Evidence Limits & Readback Truth (No Native Input Claimed):** Passing optimized mock E2E runs (`21/21` ops) verify synthetic contracts under `mock_synthetic`, **not** live native `SendInput` execution. `uia_set_value` returns `immediate_readback_matches` reflecting synchronous post-write readback only; async UI frameworks (e.g., Electron/React) may report `false` before re-render, so callers must verify delivery with a follow-up `inspect_window_text` or `verify_control_value`. Because `smh-plugin-windows-gui-input.exe` spawns per RPC, `MockInputBackend`'s in-memory clipboard resets between separate RPCs (in-process roundtrip is covered by Rust unit tests; real Windows clipboard persists across processes). Native `SendInput` remains gated off by default pending operator-supervised benign-window acceptance.
