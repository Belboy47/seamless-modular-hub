"""End-to-end test for Windows-first interactive input plugin (windows_gui_input).

Uses SMH_WINDOWS_GUI_INPUT_MOCK=1 synthetic fixtures ONLY (never injects real
mouse/keyboard events or touches real desktops). Verifies:
1. Default-deny across local device, hub policy, legacy wildcard plugin/device
   ACLs, and strict isolation from windows_gui_read permissions.
2. Local operator consent gate (SMH_GUI_INPUT_CONSENT=1 required) and live
   emergency stop-switch file (SMH_GUI_INPUT_STOP_FILE) without restart.
3. Bounded mouse_move, mouse_click, mouse_scroll, key_press, and Unicode
   type_text against verified foreground target; typed text never appears in
   MCP response or hub audit log.
4. Target/focus/elevation/stale/bounds/payload/shortcut rejections.
5. Hub disable and token revocation enforcement per operation.
6. Mid-operation focus-loss failure releasing all held keys/buttons cleanly.
"""
import json
import os
import re
import secrets
import sqlite3
import sys
from contextlib import contextmanager
from http.client import HTTPConnection
from pathlib import Path
from queue import Queue
from subprocess import PIPE, Popen
from tempfile import TemporaryDirectory
from threading import Thread
from time import sleep
from urllib.parse import urlencode

password = secrets.token_urlsafe(32)
env = dict(os.environ, SMH_ADMIN_USER="admin", SMH_ADMIN_PASSWORD=password)
ORIGIN = "http" + "://127.0.0.1:8787"
cookie = ""

repo_root = Path(__file__).resolve().parents[1]
exe = repo_root / "target/debug/smh-server"
input_plugin_exe = repo_root / "target/debug/smh-plugin-windows-gui-input"
read_plugin_exe = repo_root / "target/debug/smh-plugin-windows-gui-read"
if sys.platform == "win32":
    exe = exe.with_suffix(".exe")
    input_plugin_exe = input_plugin_exe.with_suffix(".exe")
    read_plugin_exe = read_plugin_exe.with_suffix(".exe")


def setup_plugins_dir(plugins_dir: Path):
    for folder, src_rel, bin_path in [
        ("windows-gui-input", "plugins/windows-gui-input/plugin.json", input_plugin_exe),
        ("windows-gui-read", "plugins/windows-gui-read/plugin.json", read_plugin_exe),
    ]:
        pdir = plugins_dir / folder
        pdir.mkdir(parents=True, exist_ok=True)
        manifest = json.loads((repo_root / src_rel).read_text(encoding="utf-8"))
        manifest["command"] = [str(bin_path)]
        (pdir / "plugin.json").write_text(json.dumps(manifest), encoding="utf-8")


@contextmanager
def hub(directory, port=0):
    p = Popen(
        [exe, f"127.0.0.1:{port}", "--dashboard", *sys.argv[1:]],
        cwd=directory,
        env=env,
        stdout=PIPE,
        text=True,
    )
    try:
        line = p.stdout.readline()
        assert line.startswith("LISTENING "), line
        fp_line = p.stdout.readline().strip()
        assert fp_line.startswith("HUB_FINGERPRINT "), fp_line
        yield p, int(line.split(":")[-1]), fp_line.split()[1]
    finally:
        p.kill()
        p.wait(timeout=5)
        p.stdout.close()


@contextmanager
def client(directory, port, fingerprint, plugins_dir, extra_args=None, extra_env=None):
    binary = exe.with_name(exe.name.replace("server", "client"))
    cmd = [
        binary,
        f"127.0.0.1:{port}",
        "office",
        "--hub-fingerprint",
        fingerprint,
        "--plugin-dir",
        str(plugins_dir),
    ]
    if extra_args:
        cmd.extend(extra_args)
    c_env = dict(
        os.environ,
        SMH_KEY_DIR=str(directory),
        SMH_WINDOWS_GUI_INPUT_MOCK="1",
        SMH_WINDOWS_GUI_MOCK="1",
    )
    for k in (
        "SMH_GUI_INPUT_CONSENT",
        "SMH_GUI_INPUT_STOP",
        "SMH_GUI_INPUT_STOP_FILE",
        "SMH_GUI_INPUT_ALLOW_NATIVE",
        "SMH_MOCK_INPUT_FAIL_AFTER_EVENTS",
    ):
        c_env.pop(k, None)
    if extra_env:
        c_env.update(extra_env)
    p = Popen(cmd, env=c_env, text=True, stdout=PIPE, stderr=PIPE)
    lines = Queue()

    def read():
        for line in p.stdout:
            lines.put(line.strip())
        lines.put(None)

    def expect(prefix):
        while True:
            line = lines.get(timeout=18)
            assert line is not None, prefix
            if line.startswith(prefix):
                return line

    Thread(target=read, daemon=True).start()
    try:
        yield p, expect
    finally:
        p.kill()
        p.wait(timeout=5)


def admin_post(path, data, status=303):
    global cookie
    c = HTTPConnection("127.0.0.1", 8787, timeout=5)
    try:
        headers = {
            "Host": "127.0.0.1:8787",
            "Origin": ORIGIN,
            "Cookie": cookie,
            "Content-Type": "application/x-www-form-urlencoded",
        }
        c.request("POST", path, urlencode(data), headers)
        r = c.getresponse()
        assert r.status == status, (path, r.status)
        if status == 303 and r.getheader("Set-Cookie"):
            cookie = r.getheader("Set-Cookie").split(";")[0]
        return r.read().decode()
    finally:
        c.close()


def mcp_call(token, payload, expected_status=200):
    c = HTTPConnection("127.0.0.1", 8787, timeout=15)
    try:
        headers = {
            "Host": "127.0.0.1:8787",
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        }
        c.request("POST", "/mcp", json.dumps(payload), headers)
        r = c.getresponse()
        body = r.read().decode()
        assert r.status == expected_status, (r.status, body)
        return json.loads(body) if body else None
    finally:
        c.close()


def issue_token(name, devices="*", plugins="*"):
    html = admin_post(
        "/tokens/create",
        {"name": name, "devices": devices, "plugins": plugins},
        status=200,
    )
    m = re.search(r'<code id="token">(smh_[0-9a-f]{64})</code>', html)
    assert m, f"failed to extract token for {name}"
    return m.group(1)


def call_input(token, op, args=None, req_id=10, expected_status=200):
    return mcp_call(
        token,
        {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {
                "name": "call_plugin_tool",
                "arguments": {
                    "device": "office",
                    "plugin": "windows_gui_input",
                    "op": op,
                    "args": args or {},
                },
            },
        },
        expected_status=expected_status,
    )


TARGET_1001 = {
    "hwnd": 1001,
    "expected_pid": 4242,
    "expected_title": "SMH Synthetic Main Window",
    "expected_class": "SmhMockWindow",
    "expected_bounds_px": {"x": 100, "y": 120, "width": 320, "height": 240},
}


def run_checks():
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        plugins_dir = root / "plugins"
        setup_plugins_dir(plugins_dir)
        stop_file = root / "STOP_INPUT"

        with hub(root) as (_, port, fp):
            for _ in range(50):
                try:
                    admin_post("/login", {"user": "admin", "password": password})
                    break
                except OSError:
                    sleep(0.05)

            tok_wild = issue_token("legacy_wild", devices="*", plugins="*")
            tok_wild_dev = issue_token("input_wild_dev", devices="*", plugins="windows_gui_input")
            tok_read_only = issue_token("gui_reader", devices="office", plugins="windows_gui_read")
            tok_input = issue_token("gui_operator", devices="office", plugins="windows_gui_input")

            # Phase 1: Default-deny (local disabled, hub disabled, wildcard/read-only isolation).
            with client(root / "keys", port, fp, plugins_dir) as (_, expect):
                code = expect("PAIR ").split()[1]
                admin_post("/approve", {"code": code})
                expect("ONLINE office")

                for tok_denied in (tok_wild, tok_wild_dev, tok_read_only):
                    r = call_input(tok_denied, "session_status", req_id=1)
                    assert r["result"]["isError"] is True, r

                # Explicit device+plugin ACL STILL denied by hub default policy.
                r_hub = call_input(tok_input, "session_status", req_id=2)
                assert r_hub["result"]["isError"] is True, r_hub
                assert "disabled by hub policy" in r_hub["result"]["content"][0]["text"].lower()

                # Enable on hub: STILL denied locally because --enable-plugin was not passed!
                admin_post("/plugins/toggle", {"device": "office", "plugin": "windows_gui_input", "enabled": "1"})
                r_loc = call_input(tok_input, "session_status", req_id=3)
                assert r_loc["result"]["isError"] is True, r_loc
                assert "disabled" in r_loc["result"]["content"][0]["text"].lower()

            # Phase 2: Local --enable-plugin WITHOUT SMH_GUI_INPUT_CONSENT=1 -> mutating ops fail closed.
            with client(
                root / "keys",
                port,
                fp,
                plugins_dir,
                extra_args=["--enable-plugin", "windows_gui_input"],
            ) as (_, expect):
                expect("ONLINE office")
                st = call_input(tok_input, "session_status", req_id=10)
                assert st["result"]["isError"] is False, st
                st_data = json.loads(st["result"]["content"][0]["text"])
                assert st_data["consent_granted"] is False

                r_nc = call_input(
                    tok_input,
                    "mouse_move",
                    {"target": TARGET_1001, "x": 10, "y": 10},
                    req_id=11,
                )
                assert r_nc["result"]["isError"] is True, r_nc
                assert "consent" in r_nc["result"]["content"][0]["text"].lower()

            # Phase 3: Full consented synthetic session + stop-file + bounds + zero text logging.
            with client(
                root / "keys",
                port,
                fp,
                plugins_dir,
                extra_args=["--enable-plugin", "windows_gui_input"],
                extra_env={
                    "SMH_GUI_INPUT_CONSENT": "1",
                    "SMH_GUI_INPUT_STOP_FILE": str(stop_file),
                },
            ) as (_, expect):
                expect("ONLINE office")

                # Wildcard device + read-only tokens MUST STILL be denied even when fully opted in.
                for tok_denied in (tok_wild, tok_wild_dev, tok_read_only):
                    r = call_input(tok_denied, "mouse_move", {"target": TARGET_1001, "x": 5, "y": 5}, req_id=19)
                    assert r["result"]["isError"] is True, r

                # Valid mouse_move, mouse_click, mouse_scroll, key_press, type_text.
                r_mv = call_input(tok_input, "mouse_move", {"target": TARGET_1001, "x": 15, "y": 25}, req_id=20)
                assert r_mv["result"]["isError"] is False, r_mv
                mv_data = json.loads(r_mv["result"]["content"][0]["text"])
                assert mv_data["screen_px"] == {"x": 115, "y": 145}

                r_ck = call_input(
                    tok_input,
                    "mouse_click",
                    {"target": TARGET_1001, "x": 20, "y": 30, "button": "left", "clicks": 2},
                    req_id=21,
                )
                assert r_ck["result"]["isError"] is False, r_ck

                r_sc = call_input(
                    tok_input,
                    "mouse_scroll",
                    {"target": TARGET_1001, "x": 20, "y": 30, "delta_y": -120},
                    req_id=22,
                )
                assert r_sc["result"]["isError"] is False, r_sc

                r_kp = call_input(
                    tok_input,
                    "key_press",
                    {"target": TARGET_1001, "key": "enter", "modifiers": ["ctrl"], "repeat": 2},
                    req_id=23,
                )
                assert r_kp["result"]["isError"] is False, r_kp

                secret_text = "TopSecret_日本語_999"
                r_tx = call_input(
                    tok_input,
                    "type_text",
                    {"target": TARGET_1001, "text": secret_text},
                    req_id=24,
                )
                assert r_tx["result"]["isError"] is False, r_tx
                assert secret_text not in json.dumps(r_tx)
                tx_data = json.loads(r_tx["result"]["content"][0]["text"])
                assert tx_data["chars_typed"] == len(secret_text)

                # Verify hub SQLite audit log NEVER recorded the typed text.
                db_path = root / "smh.db"
                if db_path.exists():
                    con = sqlite3.connect(str(db_path))
                    rows = con.execute("SELECT detail FROM audit_log").fetchall()
                    con.close()
                    for (detail,) in rows:
                        assert "TopSecret" not in (detail or ""), f"typed text leaked into audit_log: {detail}"

                # Negative target/focus/elevation/bounds/shortcut/forbidden-op checks.
                for op_name, op_args, needle in [
                    ("mouse_move", {"target": {"hwnd": 1002, "expected_pid": 4343}, "x": 5, "y": 5}, "foreground"),
                    ("mouse_move", {"target": {"hwnd": 1003, "expected_pid": 4444}, "x": 0, "y": 0}, "minimized"),
                    ("mouse_move", {"target": {"hwnd": 1006, "expected_pid": 4747}, "x": 5, "y": 5}, "hidden"),
                    ("mouse_move", {"target": {"hwnd": 1008, "expected_pid": 4949}, "x": 5, "y": 5}, "elevated"),
                    ("mouse_move", {"target": TARGET_1001, "x": 999, "y": 5}, "outside target window bounds"),
                    ("mouse_scroll", {"target": TARGET_1001, "x": 5, "y": 5, "delta_y": 5000}, "scroll delta"),
                    ("mouse_scroll", {"target": TARGET_1001, "x": 5, "y": 5, "delta_y": -9223372036854775808}, "scroll delta"),
                    ("key_press", {"target": TARGET_1001, "key": "delete", "modifiers": ["ctrl", "alt"]}, "ctrl+alt+delete"),
                    ("key_press", {"target": TARGET_1001, "key": "l", "modifiers": ["win"]}, "win"),
                    ("type_text", {"target": TARGET_1001, "text": "x" * 300}, "exceeds maximum"),
                    ("clipboard_read", {}, "does not support operation"),
                ]:
                    r_bad = call_input(tok_input, op_name, op_args, req_id=30)
                    assert r_bad["result"]["isError"] is True, (op_name, r_bad)
                    assert needle in r_bad["result"]["content"][0]["text"].lower(), (op_name, r_bad)

                # Live emergency stop file immediately halts input without restarting client.
                stop_file.write_text("STOP\n", encoding="utf-8")
                r_stop = call_input(tok_input, "mouse_move", {"target": TARGET_1001, "x": 5, "y": 5}, req_id=31)
                assert r_stop["result"]["isError"] is True, r_stop
                assert "stopped by local operator" in r_stop["result"]["content"][0]["text"].lower()
                stop_file.unlink()

                # Hub policy disable immediately blocks windows_gui_input.
                admin_post("/plugins/toggle", {"device": "office", "plugin": "windows_gui_input", "enabled": "0"})
                r_dis = call_input(tok_input, "mouse_move", {"target": TARGET_1001, "x": 5, "y": 5}, req_id=32)
                assert r_dis["result"]["isError"] is True, r_dis
                admin_post("/plugins/toggle", {"device": "office", "plugin": "windows_gui_input", "enabled": "1"})

                # Token revocation immediately blocks subsequent calls with HTTP 401.
                admin_post("/tokens/revoke", {"name": "gui_operator"})
                call_input(tok_input, "mouse_move", {"target": TARGET_1001, "x": 5, "y": 5}, req_id=33, expected_status=401)

            # Phase 4: Mid-operation failure / focus change releases all held keys cleanly.
            tok_input2 = issue_token("gui_operator_2", devices="office", plugins="windows_gui_input")
            with client(
                root / "keys",
                port,
                fp,
                plugins_dir,
                extra_args=["--enable-plugin", "windows_gui_input"],
                extra_env={
                    "SMH_GUI_INPUT_CONSENT": "1",
                    "SMH_MOCK_INPUT_FAIL_AFTER_EVENTS": "2",
                },
            ) as (_, expect):
                expect("ONLINE office")
                r_fail = call_input(
                    tok_input2,
                    "key_press",
                    {"target": TARGET_1001, "key": "a", "modifiers": ["ctrl", "shift"]},
                    req_id=40,
                )
                assert r_fail["result"]["isError"] is True, r_fail
                assert "released_holds=2" in r_fail["result"]["content"][0]["text"], r_fail

            # Phase 5: Missing/malformed native session controls fail closed (never fail open).
            with client(
                root / "keys",
                port,
                fp,
                plugins_dir,
                extra_args=["--enable-plugin", "windows_gui_input"],
                extra_env={
                    "SMH_GUI_INPUT_CONSENT": "1",
                    "SMH_GUI_INPUT_ALLOW_NATIVE": "1",
                    "SMH_GUI_INPUT_EXPIRES_AT": "not-a-timestamp",
                },
            ) as (_, expect):
                expect("ONLINE office")
                r_bad_cfg = call_input(
                    tok_input2,
                    "mouse_move",
                    {"target": TARGET_1001, "x": 5, "y": 5},
                    req_id=41,
                )
                assert r_bad_cfg["result"]["isError"] is True, r_bad_cfg
                assert "invalid local operator session configuration" in r_bad_cfg["result"]["content"][0]["text"].lower(), r_bad_cfg

            # Phase 6: Occluding hit target / moved cursor fail closed before pointer click & scroll.
            with client(
                root / "keys",
                port,
                fp,
                plugins_dir,
                extra_args=["--enable-plugin", "windows_gui_input"],
                extra_env={
                    "SMH_GUI_INPUT_CONSENT": "1",
                    "SMH_MOCK_INPUT_OCCLUDED_BY": "9999,8888",
                },
            ) as (_, expect):
                expect("ONLINE office")
                for op_name, op_args in [
                    ("mouse_click", {"target": TARGET_1001, "x": 20, "y": 20}),
                    ("mouse_scroll", {"target": TARGET_1001, "x": 20, "y": 20, "delta_y": -120}),
                ]:
                    r_occ = call_input(tok_input2, op_name, op_args, req_id=42)
                    assert r_occ["result"]["isError"] is True, (op_name, r_occ)
                    assert "occluded" in r_occ["result"]["content"][0]["text"].lower(), (op_name, r_occ)

            with client(
                root / "keys",
                port,
                fp,
                plugins_dir,
                extra_args=["--enable-plugin", "windows_gui_input"],
                extra_env={
                    "SMH_GUI_INPUT_CONSENT": "1",
                    "SMH_MOCK_INPUT_CURSOR_OVERRIDE": "250,250",
                },
            ) as (_, expect):
                expect("ONLINE office")
                r_cur = call_input(
                    tok_input2,
                    "mouse_click",
                    {"target": TARGET_1001, "x": 20, "y": 20},
                    req_id=43,
                )
                assert r_cur["result"]["isError"] is True, r_cur
                assert "actual cursor position" in r_cur["result"]["content"][0]["text"].lower(), r_cur

    print("windows-gui-input-e2e: ALL PASS")


if __name__ == "__main__":
    run_checks()
