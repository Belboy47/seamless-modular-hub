"""End-to-end MCP integration test: approved folder listing, boundary denial, and live revocation."""
from http.client import HTTPConnection
from pathlib import Path
from queue import Queue
from threading import Thread
from time import sleep
from subprocess import Popen, PIPE
from tempfile import TemporaryDirectory
from contextlib import contextmanager
import json
import os
import re
import secrets
import sys
from urllib.parse import urlencode

password = secrets.token_urlsafe(32)
env = dict(os.environ, SMH_ADMIN_USER="admin", SMH_ADMIN_PASSWORD=password)
origin = "http://127.0.0.1:8787"
cookie = ""

exe = Path(__file__).resolve().parents[1] / "target/debug/smh-server"
if sys.platform == "win32":
    exe = exe.with_suffix(".exe")


@contextmanager
def hub(directory, port=0):
    p = Popen([exe, f"127.0.0.1:{port}", "--dashboard", *sys.argv[1:]], cwd=directory, env=env,
              stdout=PIPE, text=True)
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
def client(directory, port, fingerprint, allow_dir=None):
    binary = exe.with_name(exe.name.replace("server", "client"))
    cmd = [binary, f"127.0.0.1:{port}", "office", "--hub-fingerprint", fingerprint]
    if allow_dir is not None:
        cmd.extend(["--allow-dir", str(allow_dir)])
    p = Popen(cmd, env=dict(os.environ, SMH_KEY_DIR=str(directory)),
              text=True, stdout=PIPE, stderr=PIPE)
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
            "Origin": origin,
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
    c = HTTPConnection("127.0.0.1", 8787, timeout=10)
    try:
        headers = {
            "Host": "127.0.0.1:8787",
            "Content-Type": "application/json",
        }
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        c.request("POST", "/mcp", json.dumps(payload), headers)
        r = c.getresponse()
        body = r.read().decode()
        assert r.status == expected_status, (r.status, body)
        return json.loads(body) if body else None
    finally:
        c.close()


def issue_token(name):
    html = admin_post("/tokens/create", {"name": name}, status=200)
    match = re.search(r'<code id="token">(smh_[0-9a-f]{64})</code>', html)
    assert match, "Expected a token on the integration creation page"
    return match.group(1)


def list_root(token, expected_status=200):
    return mcp_call(token, {
        "jsonrpc": "2.0", "id": 101, "method": "tools/call",
        "params": {"name": "list_files", "arguments": {"device": "office"}}
    }, expected_status)


with TemporaryDirectory() as directory:
    root = Path(directory)
    allowed = root / "allowed"
    sub = allowed / "sub"
    outside = root / "outside"
    sub.mkdir(parents=True)
    outside.mkdir(parents=True)
    (allowed / "note.txt").write_text("ok")
    (sub / "nested.txt").write_text("nested")
    (outside / "secret.txt").write_text("secret")

    with hub(directory) as (_, port, fp):
        admin_post("/login", {"user": "admin", "password": password})

        # Unauthenticated MCP request must fail with 401.
        mcp_call(None, {"jsonrpc": "2.0", "id": 1, "method": "initialize"}, expected_status=401)
        mcp_call("smh_invalid", {"jsonrpc": "2.0", "id": 1, "method": "initialize"}, expected_status=401)

        token = issue_token("assistant")

        # Pair device with approved folder.
        with client(root / "keys", port, fp, allow_dir=allowed) as (proc, expect):
            code = expect("PAIR ").split()[1]
            admin_post("/approve", {"code": code})
            expect("ONLINE office")

            init = mcp_call(token, {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
            assert init["result"]["serverInfo"]["name"] == "smh-server"
            mcp_call(token, {"jsonrpc": "2.0", "method": "notifications/initialized"}, expected_status=202)

            tools = mcp_call(token, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            names = {t["name"] for t in tools["result"]["tools"]}
            assert names == {
                "list_devices",
                "list_files",
                "device_info",
                "list_plugins",
                "call_plugin_tool",
                "read_plugin_artifact",
                "read_plugin_image",
                "smh_get_message",
                "smh_list_inbox",
                "smh_ack_message",
                "smh_complete_message",
            }, names

            devs = mcp_call(token, {
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {"name": "list_devices", "arguments": {}}
            })
            assert devs["result"]["isError"] is False
            dev_list = json.loads(devs["result"]["content"][0]["text"])
            assert dev_list == [{"device": "office", "online": True}], dev_list

            # List approved root.
            res = mcp_call(token, {
                "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": {"name": "list_files", "arguments": {"device": "office"}}
            })
            assert res["result"]["isError"] is False, res
            entries = json.loads(res["result"]["content"][0]["text"])
            assert entries == [{"name": "note.txt", "kind": "file"}, {"name": "sub", "kind": "dir"}], entries

            # Add a second integration only after the first has used this pairing.
            second = issue_token("assistant-two")
            assert second != token
            hello = mcp_call(second, {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
            assert hello["result"]["serverInfo"]["name"] == "smh-server"
            mcp_call(second, {"jsonrpc": "2.0", "method": "notifications/initialized"}, 202)
            assert list_root(second)["result"] == res["result"]
            assert list_root(token)["result"] == res["result"]

            # List nested folder inside approved root.
            res_sub = mcp_call(token, {
                "jsonrpc": "2.0", "id": 5, "method": "tools/call",
                "params": {"name": "list_files", "arguments": {"device": "office", "path": "sub"}}
            })
            assert res_sub["result"]["isError"] is False, res_sub
            assert json.loads(res_sub["result"]["content"][0]["text"]) == [{"name": "nested.txt", "kind": "file"}]

            # Traversal outside approved folder must be denied.
            denied_rel = mcp_call(token, {
                "jsonrpc": "2.0", "id": 6, "method": "tools/call",
                "params": {"name": "list_files", "arguments": {"device": "office", "path": "../outside"}}
            })
            assert denied_rel["result"]["isError"] is True
            assert "outside" in denied_rel["result"]["content"][0]["text"]

            # Absolute path outside approved folder must be denied.
            denied_abs = mcp_call(token, {
                "jsonrpc": "2.0", "id": 7, "method": "tools/call",
                "params": {"name": "list_files", "arguments": {"device": "office", "path": str(outside)}}
            })
            assert denied_abs["result"]["isError"] is True
            assert "outside" in denied_abs["result"]["content"][0]["text"]

            # Second capability plugin (sysinfo -> device_info) works on the same connection.
            info = mcp_call(token, {
                "jsonrpc": "2.0", "id": 71, "method": "tools/call",
                "params": {"name": "device_info", "arguments": {"device": "office"}}
            })
            assert info["result"]["isError"] is False, info
            info_obj = json.loads(info["result"]["content"][0]["text"])
            assert "os" in info_obj and "arch" in info_obj, info_obj

            # Disable the files plugin live: list_files must fail, device stays online, sysinfo still works.
            admin_post("/plugins/toggle", {"device": "office", "plugin": "files", "enabled": "0"})
            disabled_files = mcp_call(token, {
                "jsonrpc": "2.0", "id": 72, "method": "tools/call",
                "params": {"name": "list_files", "arguments": {"device": "office"}}
            })
            assert disabled_files["result"]["isError"] is True, disabled_files
            assert "disabled" in disabled_files["result"]["content"][0]["text"]

            blocked = list_root(second)["result"]
            assert blocked["isError"] and "disabled" in blocked["content"][0]["text"]
            devs_still_on = mcp_call(token, {
                "jsonrpc": "2.0", "id": 73, "method": "tools/call",
                "params": {"name": "list_devices", "arguments": {}}
            })
            assert json.loads(devs_still_on["result"]["content"][0]["text"]) == [
                {"device": "office", "online": True}
            ]

            info_after = mcp_call(token, {
                "jsonrpc": "2.0", "id": 74, "method": "tools/call",
                "params": {"name": "device_info", "arguments": {"device": "office"}}
            })
            assert info_after["result"]["isError"] is False, info_after

            plugs = mcp_call(token, {
                "jsonrpc": "2.0", "id": 75, "method": "tools/call",
                "params": {"name": "list_plugins", "arguments": {"device": "office"}}
            })
            assert plugs["result"]["isError"] is False, plugs
            plug_map = {p["name"]: p["enabled"] for p in json.loads(plugs["result"]["content"][0]["text"])}
            assert plug_map == {"files": False, "sysinfo": True}, plug_map

            # Re-enable files and disable sysinfo: list_files recovers, device_info is blocked.
            admin_post("/plugins/toggle", {"device": "office", "plugin": "files", "enabled": "1"})
            admin_post("/plugins/toggle", {"device": "office", "plugin": "sysinfo", "enabled": "0"})
            res_again = mcp_call(token, {
                "jsonrpc": "2.0", "id": 76, "method": "tools/call",
                "params": {"name": "list_files", "arguments": {"device": "office"}}
            })
            assert res_again["result"]["isError"] is False, res_again
            disabled_sysinfo = mcp_call(token, {
                "jsonrpc": "2.0", "id": 77, "method": "tools/call",
                "params": {"name": "device_info", "arguments": {"device": "office"}}
            })
            assert disabled_sysinfo["result"]["isError"] is True, disabled_sysinfo
            assert "disabled" in disabled_sysinfo["result"]["content"][0]["text"]

            # Revoking one credential must leave the original integration usable.
            assert list_root(second)["result"] == res["result"]
            admin_post("/tokens/revoke", {"name": "assistant-two"})
            list_root(second, 401)
            assert list_root(token)["result"] == res["result"]
            assert proc.poll() is None
            print("Two integrations shared one pairing, plugin policy and independent revocation passed")

            # Revoke device: live access must fail immediately.
            admin_post("/revoke", {"code": "office"})
            for _ in range(30):
                after = mcp_call(token, {
                    "jsonrpc": "2.0", "id": 8, "method": "tools/call",
                    "params": {"name": "list_files", "arguments": {"device": "office"}}
                })
                if after["result"]["isError"]:
                    break
                sleep(0.1)
            assert after["result"]["isError"] is True, after

        # Revoke AI integration token: MCP endpoint must return 401 immediately.
        admin_post("/tokens/revoke", {"name": "assistant"})
        mcp_call(token, {"jsonrpc": "2.0", "id": 9, "method": "tools/list"}, expected_status=401)

print("MCP approved-folder listing and revocation passed")
