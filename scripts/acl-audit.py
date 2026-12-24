"""Verify per-integration device/plugin ACLs, live ACL updates, persistence, and dashboard audit logging."""
from contextlib import contextmanager
from http.client import HTTPConnection
from pathlib import Path
from queue import Queue
from subprocess import PIPE, Popen
from tempfile import TemporaryDirectory
from threading import Thread
from time import sleep
from urllib.parse import urlencode
import json
import os
import re
import secrets
import sys

password = secrets.token_urlsafe(32)
env = dict(os.environ, SMH_ADMIN_USER="admin", SMH_ADMIN_PASSWORD=password)
origin = "http://127.0.0.1:8787"
cookie = ""

exe = Path(__file__).resolve().parents[1] / "target/debug/smh-server"
if sys.platform == "win32":
    exe = exe.with_suffix(".exe")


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
def client(key_dir, port, name, fingerprint, allow_dir, transport="tls"):
    binary = exe.with_name(exe.name.replace("server", "client"))
    cmd = [
        binary,
        f"127.0.0.1:{port}",
        name,
        "--hub-fingerprint",
        fingerprint,
        "--allow-dir",
        str(allow_dir),
        "--transport",
        transport,
    ]
    p = Popen(
        cmd,
        env=dict(os.environ, SMH_KEY_DIR=str(key_dir)),
        text=True,
        stdout=PIPE,
        stderr=PIPE,
    )
    lines = Queue()

    def read():
        for line in p.stdout:
            lines.put(line.strip())
        lines.put(None)

    def expect(prefix, timeout=20):
        while True:
            line = lines.get(timeout=timeout)
            assert line is not None, f"EOF waiting for {prefix} ({name})"
            if line.startswith(prefix):
                return line

    Thread(target=read, daemon=True).start()
    try:
        yield p, expect
    finally:
        p.kill()
        p.wait(timeout=5)
        p.stdout.close()
        p.stderr.close()


def req(method, path, form=None, use_cookie=True):
    c = HTTPConnection("127.0.0.1", 8787, timeout=10)
    headers = {}
    if use_cookie and cookie:
        headers["Cookie"] = cookie
    body = None
    if form is not None:
        body = urlencode(form)
        headers["Origin"] = origin
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    c.request(method, path, body, headers)
    r = c.getresponse()
    return r.status, r.headers, r.read().decode()


def sign_in():
    global cookie
    s, h, _ = req("POST", "/login", {"user": "admin", "password": password}, use_cookie=False)
    assert s == 303, s
    cookie = h["Set-Cookie"].split(";")[0]


def create_token(name, devices="", plugins=""):
    form = {"name": name}
    if devices:
        form["devices"] = devices
    if plugins:
        form["plugins"] = plugins
    s, _, b = req("POST", "/tokens/create", form)
    if s != 200:
        return s, None
    m = re.search(r'<code id="token">(smh_[0-9a-f]+)</code>', b)
    assert m, b
    return s, m.group(1)


def mcp_call(token, tool, arguments=None):
    c = HTTPConnection("127.0.0.1", 8787, timeout=10)
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": tool, "arguments": arguments or {}},
    }
    c.request(
        "POST",
        "/mcp",
        json.dumps(payload),
        {"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    r = c.getresponse()
    return r.status, json.loads(r.read().decode())


def wait_device_online(token, name, timeout=15):
    for _ in range(timeout * 4):
        s, body = mcp_call(token, "list_devices")
        if s == 200 and not body["result"]["isError"]:
            devs = json.loads(body["result"]["content"][0]["text"])
            if any(d["device"] == name and d["online"] for d in devs):
                return
        sleep(0.25)
    raise AssertionError(f"device {name} did not come online")


def main():
    mode = "threaded" if "--threaded" in sys.argv else "tokio"
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        dir_a = root / "allow-a"
        dir_b = root / "allow-b"
        dir_a.mkdir()
        dir_b.mkdir()
        (dir_a / "a.txt").write_text("from-a", encoding="utf-8")
        (dir_b / "b.txt").write_text("from-b", encoding="utf-8")

        hub_dir = root / "hub"
        hub_dir.mkdir()
        keys = root / "keys"

        with hub(hub_dir) as (_, port, fp):
            sign_in()

            # Unauthenticated /audit must be rejected
            s, _, _ = req("GET", "/audit", use_cookie=False)
            assert s == 403, f"expected 403 for unauth /audit, got {s}"

            # Pair dev-a (raw TLS) and dev-b (WSS)
            with (
                client(keys, port, "dev-a", fp, dir_a, "tls") as (_, expect_a),
                client(keys, port, "dev-b", fp, dir_b, "ws") as (_, expect_b),
            ):
                code_a = expect_a("PAIR ").split()[1]
                code_b = expect_b("PAIR ").split()[1]
                assert req("POST", "/approve", {"code": code_a})[0] == 303
                assert req("POST", "/approve", {"code": code_b})[0] == 303
                expect_a("ONLINE dev-a")
                expect_b("ONLINE dev-b")

                # Invalid plugin ACL must be rejected with 400
                s, _ = create_token("bad-bot", plugins="nonexistent")
                assert s == 400, f"expected 400 for invalid plugin ACL, got {s}"

                # Create wildcard integration and scoped integration
                s, tok_full = create_token("bot-full")
                assert s == 200 and tok_full
                s, tok_scoped = create_token("bot-scoped", devices="dev-a", plugins="sysinfo")
                assert s == 200 and tok_scoped

                wait_device_online(tok_full, "dev-a")
                wait_device_online(tok_full, "dev-b")

                # Scoped integration sees ONLY dev-a in list_devices
                s, res = mcp_call(tok_scoped, "list_devices")
                assert s == 200 and not res["result"]["isError"]
                devs = [d["device"] for d in json.loads(res["result"]["content"][0]["text"])]
                assert devs == ["dev-a"], f"expected only ['dev-a'], got {devs}"

                # Scoped integration CAN call device_info on dev-a
                s, res = mcp_call(tok_scoped, "device_info", {"device": "dev-a"})
                assert s == 200 and not res["result"]["isError"], res

                # Scoped integration CANNOT call list_files on dev-a (plugin ACL)
                s, res = mcp_call(tok_scoped, "list_files", {"device": "dev-a"})
                assert s == 200 and res["result"]["isError"], res
                assert "plugin 'files'" in res["result"]["content"][0]["text"], res

                # Scoped integration CANNOT call device_info on dev-b (device ACL)
                s, res = mcp_call(tok_scoped, "device_info", {"device": "dev-b"})
                assert s == 200 and res["result"]["isError"], res
                assert "device 'dev-b'" in res["result"]["content"][0]["text"], res

                # Full integration can still access both devices and both plugins
                s, res = mcp_call(tok_full, "list_files", {"device": "dev-b"})
                assert s == 200 and not res["result"]["isError"], res
                assert "b.txt" in res["result"]["content"][0]["text"], res

                # Live ACL update without regenerating token: expand to dev-a,dev-b and files,sysinfo
                s, _, _ = req(
                    "POST",
                    "/tokens/acl",
                    {"name": "bot-scoped", "devices": "dev-a,dev-b", "plugins": "files,sysinfo"},
                )
                assert s == 303, f"expected 303 on /tokens/acl, got {s}"

                s, res = mcp_call(tok_scoped, "list_files", {"device": "dev-a"})
                assert s == 200 and not res["result"]["isError"], res
                assert "a.txt" in res["result"]["content"][0]["text"], res

                s, res = mcp_call(tok_scoped, "device_info", {"device": "dev-b"})
                assert s == 200 and not res["result"]["isError"], res

                # Restrict live to dev-b + files only
                s, _, _ = req(
                    "POST",
                    "/tokens/acl",
                    {"name": "bot-scoped", "devices": "dev-b", "plugins": "files"},
                )
                assert s == 303, s

                s, res = mcp_call(tok_scoped, "list_files", {"device": "dev-a"})
                assert s == 200 and res["result"]["isError"], res
                s, res = mcp_call(tok_scoped, "list_files", {"device": "dev-b"})
                assert s == 200 and not res["result"]["isError"], res

                # Verify audit log JSON and dashboard HTML
                s, _, audit_raw = req("GET", "/audit")
                assert s == 200, s
                audit = json.loads(audit_raw)
                actions = {(e["actor"], e["action"], e["outcome"]) for e in audit}
                assert ("admin", "device_approve", "ok") in actions, actions
                assert ("admin", "token_create", "ok") in actions, actions
                assert ("admin", "token_acl_update", "ok") in actions, actions
                assert ("bot-scoped", "list_files", "denied") in actions, actions
                assert ("bot-scoped", "device_info", "denied") in actions, actions
                assert ("bot-scoped", "list_files", "ok") in actions, actions

                s, _, dash_html = req("GET", "/")
                assert s == 200 and "Recent Audit Log" in dash_html and "token_acl_update" in dash_html

            # Restart hub on same port and confirm ACL + audit log persistence
            saved_port = port

        with hub(hub_dir, port=saved_port) as (_, port2, fp2):
            assert fp2 == fp
            sign_in()
            with (
                client(keys, port2, "dev-a", fp2, dir_a, "tls") as (_, expect_a),
                client(keys, port2, "dev-b", fp2, dir_b, "ws") as (_, expect_b),
            ):
                expect_a("ONLINE dev-a")
                expect_b("ONLINE dev-b")
                wait_device_online(tok_full, "dev-a")
                wait_device_online(tok_full, "dev-b")

                # Persisted ACL: bot-scoped is still dev-b + files only
                s, res = mcp_call(tok_scoped, "list_files", {"device": "dev-a"})
                assert s == 200 and res["result"]["isError"], res
                s, res = mcp_call(tok_scoped, "device_info", {"device": "dev-b"})
                assert s == 200 and res["result"]["isError"], res
                s, res = mcp_call(tok_scoped, "list_files", {"device": "dev-b"})
                assert s == 200 and not res["result"]["isError"], res

                # Audit log persisted across restart
                s, _, audit_raw = req("GET", "/audit")
                assert s == 200
                audit = json.loads(audit_raw)
                assert any(e["action"] == "token_acl_update" for e in audit), audit

    print(f"acl-audit ({mode}): ALL PASSED")


if __name__ == "__main__":
    main()
