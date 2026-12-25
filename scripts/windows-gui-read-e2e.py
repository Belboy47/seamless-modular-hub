"""End-to-end test for Windows-first read-only GUI plugin (windows_gui_read)
and bounded MCP image materialization (read_plugin_image).

Uses SMH_WINDOWS_GUI_MOCK=1 synthetic fixtures ONLY (never captures any real
desktop or window). Verifies:
1. Triple-layer default-deny (local default_enabled=false, hub default=false,
   legacy wildcard integration denied).
2. Explicit opt-in across local device, hub policy, and integration ACL.
3. list_displays & list_windows physical-pixel geometry and DPI metadata.
4. capture_screen (display PNG & window JPEG) + read_plugin_image returning
   proper MCP image content with verified magic bytes and SHA-256.
5. Invalid targets, minimized window, unsupported format, and non-existent
   mutating input ops rejected cleanly.
6. Oversized (> 2 MiB) image, non-image MIME, and corrupt magic bytes fail
   closed in read_plugin_image while chunked read_plugin_artifact stays intact.
7. Cross-integration denial and revoked+recreated same-name credential denial.
8. Hub disable denial and active background TTL expiry pruning.
"""
import base64
import hashlib
import json
import os
import re
import secrets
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
gui_plugin_exe = repo_root / "target/debug/smh-plugin-windows-gui-read"
if sys.platform == "win32":
    exe = exe.with_suffix(".exe")
    gui_plugin_exe = gui_plugin_exe.with_suffix(".exe")

BAD_IMG_PLUGIN_PY = r'''import json
import os
import sys
from pathlib import Path

req = json.loads(sys.stdin.readline())
op = req.get("op")
args = req.get("args") or {}

if op == "init":
    print(json.dumps({"ok": True, "result": {"initialized": True}}))
elif op == "health":
    print(json.dumps({"ok": True, "result": {"status": "healthy", "detail": "ok"}}))
elif op == "shutdown":
    print(json.dumps({"ok": True, "result": {"shutdown": True}}))
elif op == "make_bad":
    stage_dir = os.environ["SMH_ARTIFACT_STAGING_DIR"]
    mime_type = str(args.get("mime_type", "image/png"))
    payload = bytes(args.get("raw_bytes", [78, 79, 84, 95, 80, 78, 71, 33]))
    (Path(stage_dir) / "bad.bin").write_bytes(payload)
    print(json.dumps({
        "ok": True,
        "result": {
            "smh_artifact_stage": {
                "file": "bad.bin",
                "mime_type": mime_type,
            }
        },
    }))
else:
    print(json.dumps({"ok": False, "error": f"unknown op: {op}"}))
'''


def setup_plugins_dir(plugins_dir: Path):
    gui_dir = plugins_dir / "windows-gui-read"
    gui_dir.mkdir(parents=True, exist_ok=True)
    manifest_src = json.loads(
        (repo_root / "plugins/windows-gui-read/plugin.json").read_text(encoding="utf-8")
    )
    manifest_src["command"] = [str(gui_plugin_exe)]
    (gui_dir / "plugin.json").write_text(json.dumps(manifest_src), encoding="utf-8")

    bad_dir = plugins_dir / "synth-bad-img"
    bad_dir.mkdir(parents=True, exist_ok=True)
    (bad_dir / "bad_plugin.py").write_text(BAD_IMG_PLUGIN_PY, encoding="utf-8")
    (bad_dir / "plugin.json").write_text(
        json.dumps(
            {
                "id": "synth_bad_img",
                "version": "0.1.0",
                "api_version": 1,
                "min_hub_version": "0.1.0",
                "description": "Synthetic invalid-image fixture plugin",
                "operations": ["make_bad"],
                "command": [sys.executable, "bad_plugin.py"],
            }
        ),
        encoding="utf-8",
    )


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
def client(directory, port, fingerprint, plugins_dir, extra_args=None, ttl_secs=None):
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
    c_env = dict(os.environ, SMH_KEY_DIR=str(directory), SMH_WINDOWS_GUI_MOCK="1")
    if ttl_secs is not None:
        c_env["SMH_ARTIFACT_TTL_SECS"] = str(ttl_secs)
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


def call_tool(token, name, arguments, req_id=10, expected_status=200):
    return mcp_call(
        token,
        {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        },
        expected_status=expected_status,
    )


def run_main_checks():
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        plugins_dir = root / "plugins"
        setup_plugins_dir(plugins_dir)

        with hub(root) as (_, port, fp):
            for _ in range(50):
                try:
                    admin_post("/login", {"user": "admin", "password": password})
                    break
                except OSError:
                    sleep(0.05)

            tok_wild = issue_token("legacy_wildcard", devices="*", plugins="*")
            tok_wild_dev = issue_token(
                "gui_wildcard_device",
                devices="*",
                plugins="windows_gui_read,sysinfo",
            )
            tok_a = issue_token(
                "gui_agent_a",
                devices="office",
                plugins="windows_gui_read,synth_bad_img",
            )
            tok_b = issue_token(
                "gui_agent_b",
                devices="office",
                plugins="windows_gui_read",
            )

            # Verify read_plugin_image is advertised in tools/list.
            tools_resp = mcp_call(
                tok_a, {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
            )
            tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
            assert "read_plugin_image" in tool_names, tool_names

            # Phase 1: Default-deny (no --enable-plugin windows_gui_read).
            with client(root / "keys", port, fp, plugins_dir) as (_, expect):
                code = expect("PAIR ").split()[1]
                admin_post("/approve", {"code": code})
                expect("ONLINE office")

                lp = call_tool(tok_a, "list_plugins", {"device": "office"}, req_id=2)
                assert lp["result"]["isError"] is False, lp
                lp_data = json.loads(lp["result"]["content"][0]["text"])
                plugins_list = lp_data["plugins"] if isinstance(lp_data, dict) else lp_data
                gui_entry = [p for p in plugins_list if p["name"] == "windows_gui_read"]
                assert len(gui_entry) == 1, lp_data
                assert gui_entry[0]["enabled"] is False, gui_entry[0]

                # Legacy wildcard integration MUST NOT access windows_gui_read.
                r_wild = call_tool(
                    tok_wild,
                    "call_plugin_tool",
                    {"device": "office", "plugin": "windows_gui_read", "op": "list_displays"},
                    req_id=3,
                )
                assert r_wild["result"]["isError"] is True, r_wild
                assert "not allowed" in r_wild["result"]["content"][0]["text"].lower(), r_wild

                # Explicit integration is STILL denied by hub default policy.
                r_hub_deny = call_tool(
                    tok_a,
                    "call_plugin_tool",
                    {"device": "office", "plugin": "windows_gui_read", "op": "list_displays"},
                    req_id=4,
                )
                assert r_hub_deny["result"]["isError"] is True, r_hub_deny
                assert "disabled by hub policy" in r_hub_deny["result"]["content"][0]["text"].lower()

                # Enable on hub: STILL denied locally because --enable-plugin was not passed!
                admin_post(
                    "/plugins/toggle",
                    {"device": "office", "plugin": "windows_gui_read", "enabled": "1"},
                )
                sleep(0.2)
                r_local_deny = call_tool(
                    tok_a,
                    "call_plugin_tool",
                    {"device": "office", "plugin": "windows_gui_read", "op": "list_displays"},
                    req_id=5,
                )
                assert r_local_deny["result"]["isError"] is True, r_local_deny
                assert "disabled" in r_local_deny["result"]["content"][0]["text"].lower()

            # Phase 2: Explicit opt-in (--enable-plugin windows_gui_read, mock backend).
            with client(
                root / "keys",
                port,
                fp,
                plugins_dir,
                extra_args=["--enable-plugin", "windows_gui_read"],
            ) as (_, expect):
                expect("ONLINE office")

                # Legacy wildcard integration MUST STILL be denied even when opted in.
                r_wild2 = call_tool(
                    tok_wild,
                    "call_plugin_tool",
                    {"device": "office", "plugin": "windows_gui_read", "op": "list_displays"},
                    req_id=10,
                )
                assert r_wild2["result"]["isError"] is True, r_wild2

                # Explicit plugin + empty/wildcard device ACL MUST be denied for GUI plugin,
                # while still permitting legacy non-GUI plugin (sysinfo).
                r_wild_dev_gui = call_tool(
                    tok_wild_dev,
                    "call_plugin_tool",
                    {"device": "office", "plugin": "windows_gui_read", "op": "list_displays"},
                    req_id=101,
                )
                assert r_wild_dev_gui["result"]["isError"] is True, r_wild_dev_gui
                assert "not allowed to access device" in r_wild_dev_gui["result"]["content"][0]["text"].lower()

                r_wild_dev_sys = call_tool(
                    tok_wild_dev,
                    "device_info",
                    {"device": "office"},
                    req_id=102,
                )
                assert r_wild_dev_sys["result"]["isError"] is False, r_wild_dev_sys

                # list_displays: physical pixels + multi-monitor DPI metadata.
                ld = call_tool(
                    tok_a,
                    "call_plugin_tool",
                    {"device": "office", "plugin": "windows_gui_read", "op": "list_displays"},
                    req_id=11,
                )
                assert ld["result"]["isError"] is False, ld
                ld_data = json.loads(ld["result"]["content"][0]["text"])
                assert ld_data["backend"] == "mock_synthetic", ld_data
                assert ld_data["coordinate_space"] == "physical_pixels"
                assert len(ld_data["displays"]) == 2
                d1, d2 = ld_data["displays"]
                assert d1["id"] == "DISPLAY1" and d1["is_primary"] is True
                assert d1["dpi_x"] == 96 and d1["scale_factor"] == 1.0
                assert d2["id"] == "DISPLAY2" and d2["dpi_x"] == 144 and d2["scale_factor"] == 1.5
                assert d2["bounds_px"]["x"] == 1920 and d2["bounds_px"]["width"] == 2560

                # list_windows: physical rects, DPI, minimized flag.
                lw = call_tool(
                    tok_a,
                    "call_plugin_tool",
                    {
                        "device": "office",
                        "plugin": "windows_gui_read",
                        "op": "list_windows",
                        "args": {"include_minimized": True},
                    },
                    req_id=12,
                )
                assert lw["result"]["isError"] is False, lw
                lw_data = json.loads(lw["result"]["content"][0]["text"])
                assert len(lw_data["windows"]) >= 4
                assert any(w["hwnd"] == 1003 and w["is_minimized"] is True for w in lw_data["windows"])

                # capture_screen (display -> PNG) + read_plugin_image -> MCP image block.
                cap_png = call_tool(
                    tok_a,
                    "call_plugin_tool",
                    {
                        "device": "office",
                        "plugin": "windows_gui_read",
                        "op": "capture_screen",
                        "args": {
                            "target_type": "display",
                            "display_id": "DISPLAY1",
                            "format": "png",
                            "max_width": 320,
                        },
                    },
                    req_id=13,
                )
                assert cap_png["result"]["isError"] is False, cap_png
                cap_png_data = json.loads(cap_png["result"]["content"][0]["text"])
                art_png = cap_png_data["artifact"]
                assert art_png["mime_type"] == "image/png"
                assert cap_png_data["capture_width_px"] == 320

                img_png = call_tool(
                    tok_a,
                    "read_plugin_image",
                    {
                        "device": "office",
                        "plugin": "windows_gui_read",
                        "artifact_id": art_png["artifact_id"],
                    },
                    req_id=14,
                )
                assert img_png["result"]["isError"] is False, img_png
                content = img_png["result"]["content"]
                img_blocks = [c for c in content if c.get("type") == "image"]
                assert len(img_blocks) == 1, content
                assert img_blocks[0]["mimeType"] == "image/png"
                raw_png = base64.b64decode(img_blocks[0]["data"], validate=True)
                assert raw_png.startswith(b"\x89PNG\r\n\x1a\n")
                assert len(raw_png) == art_png["total_bytes"]
                assert hashlib.sha256(raw_png).hexdigest() == art_png["sha256"]

                # capture_screen (window -> JPEG) + read_plugin_image -> MCP image block.
                cap_jpg = call_tool(
                    tok_a,
                    "call_plugin_tool",
                    {
                        "device": "office",
                        "plugin": "windows_gui_read",
                        "op": "capture_screen",
                        "args": {
                            "target_type": "window",
                            "hwnd": 1002,
                            "format": "jpeg",
                            "quality": 85,
                        },
                    },
                    req_id=15,
                )
                assert cap_jpg["result"]["isError"] is False, cap_jpg
                cap_jpg_data = json.loads(cap_jpg["result"]["content"][0]["text"])
                art_jpg = cap_jpg_data["artifact"]
                assert art_jpg["mime_type"] == "image/jpeg"

                img_jpg = call_tool(
                    tok_a,
                    "read_plugin_image",
                    {
                        "device": "office",
                        "plugin": "windows_gui_read",
                        "artifact_id": art_jpg["artifact_id"],
                    },
                    req_id=16,
                )
                assert img_jpg["result"]["isError"] is False, img_jpg
                jpg_block = [c for c in img_jpg["result"]["content"] if c.get("type") == "image"][0]
                assert jpg_block["mimeType"] == "image/jpeg"
                raw_jpg = base64.b64decode(jpg_block["data"], validate=True)
                assert raw_jpg[:3] == b"\xff\xd8\xff" and raw_jpg[-2:] == b"\xff\xd9"
                assert hashlib.sha256(raw_jpg).hexdigest() == art_jpg["sha256"]

                # Invalid targets / minimized / hidden / PrintWindow fail-closed / extreme bounds / unsupported format.
                for bad_args, expected in [
                    ({"target_type": "display", "display_id": "DISPLAY99"}, "unknown display_id"),
                    ({"target_type": "window", "hwnd": 1003}, "minimized"),
                    ({"target_type": "window", "hwnd": 1005}, "fallback is disabled"),
                    ({"target_type": "window", "hwnd": 1006}, "hidden"),
                    ({"target_type": "window", "hwnd": 1007}, "exceed maximum allowed"),
                    ({"target_type": "display", "display_id": "DISPLAY1", "format": "bmp"}, "unsupported format"),
                    ({}, "target_type"),
                ]:
                    r_bad = call_tool(
                        tok_a,
                        "call_plugin_tool",
                        {"device": "office", "plugin": "windows_gui_read", "op": "capture_screen", "args": bad_args},
                        req_id=20,
                    )
                    assert r_bad["result"]["isError"] is True, r_bad
                    assert expected in r_bad["result"]["content"][0]["text"].lower(), r_bad

                r_mut = call_tool(
                    tok_a,
                    "call_plugin_tool",
                    {"device": "office", "plugin": "windows_gui_read", "op": "mouse_click", "args": {"x": 1, "y": 1}},
                    req_id=21,
                )
                assert r_mut["result"]["isError"] is True, r_mut

                # Oversized (> 2 MiB) image: stages under 8 MiB, chunk API works, read_plugin_image fails closed.
                cap_big = call_tool(
                    tok_a,
                    "call_plugin_tool",
                    {
                        "device": "office",
                        "plugin": "windows_gui_read",
                        "op": "capture_screen",
                        "args": {
                            "target_type": "window",
                            "hwnd": 1004,
                            "format": "png",
                            "max_bytes": 8 * 1024 * 1024,
                        },
                    },
                    req_id=22,
                )
                assert cap_big["result"]["isError"] is False, cap_big
                art_big = json.loads(cap_big["result"]["content"][0]["text"])["artifact"]
                assert art_big["total_bytes"] > 2 * 1024 * 1024, art_big

                chunk0 = call_tool(
                    tok_a,
                    "read_plugin_artifact",
                    {"device": "office", "plugin": "windows_gui_read", "artifact_id": art_big["artifact_id"], "offset": 0, "max_bytes": 32768},
                    req_id=23,
                )
                assert chunk0["result"]["isError"] is False, chunk0

                img_big = call_tool(
                    tok_a,
                    "read_plugin_image",
                    {"device": "office", "plugin": "windows_gui_read", "artifact_id": art_big["artifact_id"]},
                    req_id=24,
                )
                assert img_big["result"]["isError"] is True, img_big
                assert "limit" in img_big["result"]["content"][0]["text"].lower()

                # Non-image MIME and corrupt magic bytes fail closed in read_plugin_image.
                for mime_t, raw_b, needle in [
                    ("application/octet-stream", [1, 2, 3, 4], "not an allowed image"),
                    ("image/png", [78, 79, 84, 95, 80, 78, 71, 33], "magic bytes"),
                ]:
                    st = call_tool(
                        tok_a,
                        "call_plugin_tool",
                        {"device": "office", "plugin": "synth_bad_img", "op": "make_bad", "args": {"mime_type": mime_t, "raw_bytes": raw_b}},
                        req_id=25,
                    )
                    assert st["result"]["isError"] is False, st
                    bad_art = json.loads(st["result"]["content"][0]["text"])["artifact"]["artifact_id"]
                    ri = call_tool(
                        tok_a,
                        "read_plugin_image",
                        {"device": "office", "plugin": "synth_bad_img", "artifact_id": bad_art},
                        req_id=26,
                    )
                    assert ri["result"]["isError"] is True, ri
                    assert needle in ri["result"]["content"][0]["text"].lower(), ri

                # Cross-integration denial & wildcard-device denial across read_plugin_image and read_plugin_artifact.
                for tok_denied in (tok_b, tok_wild_dev):
                    for tool_name, extra in [("read_plugin_image", {}), ("read_plugin_artifact", {"offset": 0})]:
                        r_cross = call_tool(
                            tok_denied,
                            tool_name,
                            {"device": "office", "plugin": "windows_gui_read", "artifact_id": art_png["artifact_id"], **extra},
                            req_id=27,
                        )
                        assert r_cross["result"]["isError"] is True, r_cross

                # Revocation + same-name recreation denial (credential_id binding).
                admin_post("/tokens/revoke", {"name": "gui_agent_a"})
                call_tool(
                    tok_a,
                    "read_plugin_image",
                    {"device": "office", "plugin": "windows_gui_read", "artifact_id": art_png["artifact_id"]},
                    req_id=28,
                    expected_status=401,
                )

                tok_a_recreated = issue_token(
                    "gui_agent_a",
                    devices="office",
                    plugins="windows_gui_read",
                )
                for tool_name, extra in [("read_plugin_image", {}), ("read_plugin_artifact", {"offset": 0})]:
                    r_re = call_tool(
                        tok_a_recreated,
                        tool_name,
                        {"device": "office", "plugin": "windows_gui_read", "artifact_id": art_png["artifact_id"], **extra},
                        req_id=29,
                    )
                    assert r_re["result"]["isError"] is True, r_re

                # Hub policy disable blocks reading an already-staged image.
                cap_fresh = call_tool(
                    tok_a_recreated,
                    "call_plugin_tool",
                    {
                        "device": "office",
                        "plugin": "windows_gui_read",
                        "op": "capture_screen",
                        "args": {"target_type": "display", "display_id": "DISPLAY1", "format": "png", "max_width": 160},
                    },
                    req_id=30,
                )
                assert cap_fresh["result"]["isError"] is False, cap_fresh
                art_fresh = json.loads(cap_fresh["result"]["content"][0]["text"])["artifact"]["artifact_id"]
                admin_post("/plugins/toggle", {"device": "office", "plugin": "windows_gui_read", "enabled": "0"})
                r_dis = call_tool(
                    tok_a_recreated,
                    "read_plugin_image",
                    {"device": "office", "plugin": "windows_gui_read", "artifact_id": art_fresh},
                    req_id=31,
                )
                assert r_dis["result"]["isError"] is True, r_dis
                admin_post("/plugins/toggle", {"device": "office", "plugin": "windows_gui_read", "enabled": "1"})

            # Phase 3: Active TTL expiry pruning (SMH_ARTIFACT_TTL_SECS=1).
            with client(
                root / "keys",
                port,
                fp,
                plugins_dir,
                extra_args=["--enable-plugin", "windows_gui_read"],
                ttl_secs=1,
            ) as (_, expect):
                expect("ONLINE office")
                cap_ttl = call_tool(
                    tok_a_recreated,
                    "call_plugin_tool",
                    {
                        "device": "office",
                        "plugin": "windows_gui_read",
                        "op": "capture_screen",
                        "args": {"target_type": "display", "display_id": "DISPLAY1", "format": "png", "max_width": 160},
                    },
                    req_id=40,
                )
                assert cap_ttl["result"]["isError"] is False, cap_ttl
                art_ttl = json.loads(cap_ttl["result"]["content"][0]["text"])["artifact"]["artifact_id"]
                sleep(2.2)
                r_exp = call_tool(
                    tok_a_recreated,
                    "read_plugin_image",
                    {"device": "office", "plugin": "windows_gui_read", "artifact_id": art_ttl},
                    req_id=41,
                )
                assert r_exp["result"]["isError"] is True, r_exp

    print("windows-gui-read-e2e: ALL PASS")


if __name__ == "__main__":
    run_main_checks()
