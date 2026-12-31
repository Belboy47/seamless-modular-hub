"""GUI-088C — Self-Owned Benign Win32 Fixture (Responsive Message Pump + Single-Line EDIT).

Derived directly from GUI-086F (preserved untouched) to address GUI-087C findings:
- Replaces PeekMessageW + time.sleep(0.05) polling with standard Win32
  MsgWaitForMultipleObjectsEx(0, None, remaining_ms, QS_ALLINPUT, MWMO_INPUTAVAILABLE)
  so cross-process UIA/COM proxy messages (WM_GETOBJECT, EM_*, WM_GETTEXT) are
  serviced immediately without up to 50 ms per-message stall.
- Uses single-line Win32 EDIT (WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL)
  instead of ES_MULTILINE so UIA ValuePattern is supported per Microsoft Learn (GUI-084E).
- Preserves exact identity, control IDs, Python 3.13 HICON alias, fail-closed handle checks,
  state machine, non-secret JSON output schema, and zero foreground/clipboard/disk calls.
- Default mode is --dry-run (validates action-counter state machine & guards only).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from dataclasses import dataclass

FIXTURE_TITLE = "SMH-GUI-079A-Benign-Action-Fixture"
FIXTURE_CLASS = "SMH_GUI_079A_BenignActionClass"
BTN_RECORD_ACTION_ID = 1001
BTN_RECORD_ACTION_LABEL = "Record Action"
EDIT_COMPOSER_ID = 1002
STATIC_STATUS_ID = 1003


def verify_owned_fixture_target(
    *,
    hwnd: int,
    pid: int,
    title: str,
    expected_pid: int,
) -> tuple[bool, str]:
    """Fail-closed guard refusing any personal or non-fixture window."""
    if hwnd <= 0:
        return False, "invalid hwnd (<= 0)"
    if pid <= 0 or expected_pid <= 0 or pid != expected_pid:
        return False, f"pid mismatch: actual={pid}, expected_fixture_pid={expected_pid}"
    if title != FIXTURE_TITLE:
        return False, f"title mismatch: refusing non-fixture window '{title}'"
    return True, "ok"


@dataclass
class FixtureActionState:
    """Deterministic in-process state updated on harmless BUTTON click."""

    composer_text: str = ""
    action_count: int = 0
    last_text_utf8_bytes: int = 0
    last_text_sha256: str = ""

    def record_action_and_clear(self) -> dict[str, object]:
        raw = self.composer_text.encode("utf-8")
        self.action_count += 1
        self.last_text_utf8_bytes = len(raw)
        self.last_text_sha256 = hashlib.sha256(raw).hexdigest()
        self.composer_text = ""
        return {
            "event": "action_recorded",
            "action_count": self.action_count,
            "text_utf8_bytes": self.last_text_utf8_bytes,
            "text_sha256": self.last_text_sha256,
            "composer_cleared": self.composer_text == "",
        }

    def status_label(self) -> str:
        return f"Actions: {self.action_count} | Last: {self.last_text_utf8_bytes} bytes"


def _launch_win32_fixture(duration_secs: float, role: str, x: int, y: int) -> int:
    """Create the benign Win32 fixture window (serialized owner-approved slot ONLY)."""
    if sys.platform != "win32":
        print(json.dumps({"ok": False, "error": "Windows required for native fixture"}))
        return 2

    import ctypes
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    LRESULT = ctypes.c_ssize_t
    WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)

    user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user32.DefWindowProcW.restype = LRESULT
    user32.RegisterClassW.argtypes = [ctypes.c_void_p]
    user32.RegisterClassW.restype = wintypes.ATOM
    user32.UnregisterClassW.argtypes = [wintypes.LPCWSTR, wintypes.HINSTANCE]
    user32.UnregisterClassW.restype = wintypes.BOOL
    user32.CreateWindowExW.argtypes = [
        wintypes.DWORD,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        wintypes.HWND,
        wintypes.HMENU,
        wintypes.HINSTANCE,
        ctypes.c_void_p,
    ]
    user32.CreateWindowExW.restype = wintypes.HWND
    user32.DestroyWindow.argtypes = [wintypes.HWND]
    user32.DestroyWindow.restype = wintypes.BOOL
    user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
    user32.GetWindowTextLengthW.restype = ctypes.c_int
    user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.GetWindowTextW.restype = ctypes.c_int
    user32.SetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPCWSTR]
    user32.SetWindowTextW.restype = wintypes.BOOL
    user32.PeekMessageW.argtypes = [ctypes.c_void_p, wintypes.HWND, wintypes.UINT, wintypes.UINT, wintypes.UINT]
    user32.PeekMessageW.restype = wintypes.BOOL
    user32.TranslateMessage.argtypes = [ctypes.c_void_p]
    user32.TranslateMessage.restype = wintypes.BOOL
    user32.DispatchMessageW.argtypes = [ctypes.c_void_p]
    user32.DispatchMessageW.restype = LRESULT
    user32.MsgWaitForMultipleObjectsEx.argtypes = [
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
    ]
    user32.MsgWaitForMultipleObjectsEx.restype = wintypes.DWORD
    user32.PostQuitMessage.argtypes = [ctypes.c_int]
    user32.PostQuitMessage.restype = None
    kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    kernel32.GetModuleHandleW.restype = wintypes.HMODULE

    WS_OVERLAPPEDWINDOW = 0x00CF0000
    WS_VISIBLE = 0x10000000
    WS_CHILD = 0x40000000
    WS_TABSTOP = 0x00010000
    WS_BORDER = 0x00800000
    ES_AUTOHSCROLL = 0x0080
    BS_PUSHBUTTON = 0x0000
    WM_COMMAND = 0x0111
    WM_DESTROY = 0x0002
    WM_QUIT = 0x0012
    BN_CLICKED = 0
    EN_CHANGE = 0x0300
    EN_SETFOCUS = 0x0100
    EN_KILLFOCUS = 0x0200
    WM_SETFOCUS = 0x0007
    WM_KILLFOCUS = 0x0008
    PM_REMOVE = 0x0001
    QS_ALLINPUT = 0x04FF
    MWMO_INPUTAVAILABLE = 0x0004
    WAIT_TIMEOUT = 258
    WAIT_FAILED = 0xFFFFFFFF

    state = FixtureActionState()
    handles: dict[str, int] = {"edit": 0, "button": 0, "status": 0}

    def emit(event):
        print(json.dumps(dict(event, role=role, pid=os.getpid(), mono_ns=time.perf_counter_ns())), flush=True)

    def read_edit():
        edit = handles["edit"]
        if not edit:
            raise RuntimeError("edit identity unavailable")
        length = user32.GetWindowTextLengthW(edit)
        if length < 0 or length > 4096:
            raise RuntimeError("fixture edit length outside bounded oracle")
        buf = ctypes.create_unicode_buffer(length + 1)
        actual = user32.GetWindowTextW(edit, buf, length + 1)
        if actual != length:
            raise RuntimeError("fixture edit readback length changed")
        return buf.value

    def snapshot(event):
        raw = read_edit().encode("utf-8")
        emit({"event": event, "action_count": state.action_count,
              "text_utf8_bytes": len(raw), "text_sha256": hashlib.sha256(raw).hexdigest(),
              "composer_cleared": not raw})

    @WNDPROC
    def wnd_proc(hwnd, msg, wparam, lparam):
        if msg == WM_COMMAND:
            ctrl_id = int(wparam) & 0xFFFF
            notify_code = (int(wparam) >> 16) & 0xFFFF
            try:
                if ctrl_id == EDIT_COMPOSER_ID and int(lparam) == handles["edit"] and handles["edit"]:
                    if notify_code == EN_CHANGE:
                        snapshot("edit_changed")
                    elif notify_code in (EN_SETFOCUS, EN_KILLFOCUS):
                        emit({"event":"edit_focus", "focused": notify_code == EN_SETFOCUS})
                if ctrl_id == BTN_RECORD_ACTION_ID and notify_code == BN_CLICKED:
                    if not handles["button"] or int(lparam) != handles["button"]:
                        raise RuntimeError("button handle mismatch")
                    state.composer_text = read_edit()
                    event = state.record_action_and_clear()
                    if not user32.SetWindowTextW(handles["edit"], ""):
                        raise RuntimeError("clear failed")
                    event["composer_cleared"] = (read_edit() == "")
                    if not user32.SetWindowTextW(handles["status"], state.status_label()):
                        raise RuntimeError("status update failed")
                    emit(event)
                    return 0
            except Exception:
                emit({"event":"oracle_error", "reason":"fixture readback or identity failure"})
                user32.PostQuitMessage(1)
                return 0
        if msg in (WM_SETFOCUS, WM_KILLFOCUS):
            emit({"event":"window_focus", "focused":msg == WM_SETFOCUS})
        if msg == WM_DESTROY:
            user32.PostQuitMessage(0)
            return 0
        return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    class WNDCLASSW(ctypes.Structure):
        _fields_ = [
            ("style", wintypes.UINT),
            ("lpfnWndProc", WNDPROC),
            ("cbClsExtra", ctypes.c_int),
            ("cbWndExtra", ctypes.c_int),
            ("hInstance", wintypes.HINSTANCE),
            ("hIcon", wintypes.HICON),
            ("hCursor", wintypes.HICON),  # WinDef.h: HCURSOR aliases HICON; ctypes 3.13 lacks HCURSOR
            ("hbrBackground", wintypes.HBRUSH),
            ("lpszMenuName", wintypes.LPCWSTR),
            ("lpszClassName", wintypes.LPCWSTR),
        ]

    hinst = kernel32.GetModuleHandleW(None)
    wc = WNDCLASSW()
    wc.lpfnWndProc = wnd_proc
    wc.hInstance = hinst
    wc.lpszClassName = FIXTURE_CLASS
    if not user32.RegisterClassW(ctypes.byref(wc)):
        print(json.dumps({"ok": False, "error": f"RegisterClassW failed: {ctypes.get_last_error()}"}))
        return 1

    # Never calls SetForegroundWindow so callers keep full control during serialized slots.
    hwnd = user32.CreateWindowExW(
        0,
        FIXTURE_CLASS,
        FIXTURE_TITLE,
        WS_OVERLAPPEDWINDOW | WS_VISIBLE,
        x,
        y,
        540,
        320,
        None,
        None,
        hinst,
        None,
    )
    if not hwnd:
        print(json.dumps({"ok": False, "error": f"CreateWindowExW failed: {ctypes.get_last_error()}"}))
        user32.UnregisterClassW(FIXTURE_CLASS, hinst)
        return 1

    edit_h = user32.CreateWindowExW(
        0,
        "EDIT",
        "",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL,
        16,
        16,
        492,
        32,
        hwnd,
        wintypes.HMENU(EDIT_COMPOSER_ID),
        hinst,
        None,
    )
    btn_h = user32.CreateWindowExW(
        0,
        "BUTTON",
        BTN_RECORD_ACTION_LABEL,
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
        16,
        64,
        160,
        38,
        hwnd,
        wintypes.HMENU(BTN_RECORD_ACTION_ID),
        hinst,
        None,
    )
    status_h = user32.CreateWindowExW(
        0,
        "STATIC",
        state.status_label(),
        WS_CHILD | WS_VISIBLE,
        192,
        72,
        316,
        28,
        hwnd,
        wintypes.HMENU(STATIC_STATUS_ID),
        hinst,
        None,
    )
    if not all((edit_h, btn_h, status_h)):
        print(json.dumps({"ok": False, "error": "Failed to create all three fixture child controls"}), flush=True)
        user32.DestroyWindow(hwnd)
        user32.UnregisterClassW(FIXTURE_CLASS, hinst)
        return 1
    handles["edit"] = int(edit_h or 0)
    handles["button"] = int(btn_h or 0)
    handles["status"] = int(status_h or 0)

    print(
        json.dumps(
            {
                "ok": True,
                "hwnd": int(hwnd),
                "edit_hwnd": handles["edit"],
                "button_hwnd": handles["button"],
                "button_label": BTN_RECORD_ACTION_LABEL,
                "status_hwnd": handles["status"],
                "pid": os.getpid(),
                "title": FIXTURE_TITLE,
                "class_name": FIXTURE_CLASS,
                "role": role,
                "mono_ns": time.perf_counter_ns(),
            }
        ),
        flush=True,
    )

    snapshot('initial_state')
    msg = wintypes.MSG()
    deadline = time.monotonic() + max(0.5, duration_secs)
    exit_code = 0
    quit_received = False
    next_snapshot = time.monotonic() + .1
    try:
        while not quit_received:
            while user32.PeekMessageW(ctypes.byref(msg), None, 0, 0, PM_REMOVE):
                if msg.message == WM_QUIT:
                    quit_received = True
                    exit_code = int(msg.wParam)
                    break
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))
            if quit_received:
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                break
            now = time.monotonic()
            if now >= next_snapshot:
                snapshot('state_sample')
                next_snapshot = now + .1
            wait_ms = max(1, min(100, int(remaining * 1000.0)))
            wait_rc = int(
                user32.MsgWaitForMultipleObjectsEx(
                    0,
                    None,
                    wait_ms,
                    QS_ALLINPUT,
                    MWMO_INPUTAVAILABLE,
                )
            )
            if wait_rc == WAIT_FAILED:
                print(
                    json.dumps({"ok": False, "error": f"MsgWaitForMultipleObjectsEx failed: {ctypes.get_last_error()}"}),
                    file=sys.stderr,
                    flush=True,
                )
                exit_code = 1
                break
            if wait_rc == WAIT_TIMEOUT and time.monotonic() >= deadline:
                break
    finally:
        try:
            snapshot('final_state')
        except Exception:
            emit({'event':'oracle_error','reason':'final snapshot failed'})
            exit_code=1
        user32.DestroyWindow(hwnd)
        user32.UnregisterClassW(FIXTURE_CLASS, hinst)
    return exit_code


def run_dry_run() -> int:
    # 1. Ownership guard tests
    ok_good, _ = verify_owned_fixture_target(
        hwnd=1001, pid=4242, title=FIXTURE_TITLE, expected_pid=4242
    )
    ok_bad_pid, r_pid = verify_owned_fixture_target(
        hwnd=657286, pid=10264, title="ChatGPT", expected_pid=4242
    )
    ok_bad_title, r_title = verify_owned_fixture_target(
        hwnd=1001, pid=4242, title="ChatGPT", expected_pid=4242
    )
    assert ok_good is True
    assert ok_bad_pid is False and "pid mismatch" in r_pid
    assert ok_bad_title is False and "refusing non-fixture window" in r_title

    # 2. Harmless action counter + clear-on-submit state machine
    st = FixtureActionState()
    assert st.status_label() == "Actions: 0 | Last: 0 bytes"
    st.composer_text = "SMH-GUI-079A-SYNTHETIC"
    ev1 = st.record_action_and_clear()
    assert ev1["action_count"] == 1
    assert ev1["text_utf8_bytes"] == len("SMH-GUI-079A-SYNTHETIC".encode("utf-8"))
    assert ev1["composer_cleared"] is True
    assert st.composer_text == ""
    assert st.status_label() == f"Actions: 1 | Last: {ev1['text_utf8_bytes']} bytes"

    st.composer_text = "Second test"
    ev2 = st.record_action_and_clear()
    assert ev2["action_count"] == 2
    assert ev2["text_sha256"] != ev1["text_sha256"]
    assert ev2["composer_cleared"] is True

    print(
        json.dumps(
            {
                "mode": "dry_run_only",
                "fixture_title": FIXTURE_TITLE,
                "fixture_class": FIXTURE_CLASS,
                "button_label": BTN_RECORD_ACTION_LABEL,
                "windows_created": 0,
                "clipboard_touched": False,
                "foreground_touched": False,
                "checks": "PASS",
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="GUI-088C benign Win32 action fixture")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate action-counter logic and guards only (default behavior).",
    )
    parser.add_argument(
        "--launch",
        action="store_true",
        help="Create the real benign Win32 window (owner-approved serialized slot ONLY).",
    )
    parser.add_argument(
        "--duration-secs",
        type=float,
        default=120.0,
        help="Auto-exit timeout when --launch is specified.",
    )
    parser.add_argument("--role", choices=("target","decoy"))
    parser.add_argument("--x", type=int, default=120)
    parser.add_argument("--y", type=int, default=120)
    args = parser.parse_args()
    if args.launch:
        if not args.role or not 1 <= args.duration_secs <= 300:
            parser.error("launch requires role and duration 1..300 seconds")
        return _launch_win32_fixture(args.duration_secs,args.role,args.x,args.y)
    return run_dry_run()


if __name__ == "__main__":
    raise SystemExit(main())
