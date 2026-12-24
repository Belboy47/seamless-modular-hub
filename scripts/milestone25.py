"""Milestone 2.5 integration test: permission hierarchy, bounded concurrency, and plugin state sync."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.client import HTTPConnection
from pathlib import Path
from queue import Queue
from subprocess import PIPE, Popen
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic, sleep
from urllib.parse import urlencode
import ctypes
import json
import os
import re
import secrets
import signal
import sys

password = secrets.token_urlsafe(32)
env = dict(os.environ, SMH_ADMIN_USER="admin", SMH_ADMIN_PASSWORD=password)
origin = "http://127.0.0.1:8787"
cookie = ""

exe = Path(__file__).resolve().parents[1] / "target/debug/smh-server"
if sys.platform == "win32":
    exe = exe.with_suffix(".exe")


def suspend_process(pid):
    if sys.platform == "win32":
        kernel32 = ctypes.windll.kernel32
        ntdll = ctypes.windll.ntdll
        handle = kernel32.OpenProcess(0x0800, False, pid)
        assert handle, f"OpenProcess failed for {pid}"
        try:
            res = ntdll.NtSuspendProcess(handle)
            assert res == 0, f"NtSuspendProcess failed: {res}"
        finally:
            kernel32.CloseHandle(handle)
    else:
        os.kill(pid, signal.SIGSTOP)


def resume_process(pid):
    if sys.platform == "win32":
        kernel32 = ctypes.windll.kernel32
        ntdll = ctypes.windll.ntdll
        handle = kernel32.OpenProcess(0x0800, False, pid)
        if handle:
            try:
                ntdll.NtResumeProcess(handle)
            finally:
                kernel32.CloseHandle(handle)
    else:
        os.kill(pid, signal.SIGCONT)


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
def client(key_dir, port, name, fingerprint, allow_dir=None, disable_plugins=()):
    binary = exe.with_name(exe.name.replace("server", "client"))
    cmd = [binary, f"127.0.0.1:{port}", name, "--hub-fingerprint", fingerprint]
    if allow_dir is not None:
        cmd.extend(["--allow-dir", str(allow_dir)])
    for plug in disable_plugins:
        cmd.extend(["--disable-plugin", plug])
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
            assert line is not None, f"EOF waiting for {prefix}"
            if line.startswith(prefix):
                return line

    Thread(target=read, daemon=True).start()
    try:
        yield p, expect
    finally:
        resume_process(p.pid)
        p.kill()
        p.wait(timeout=5)


def admin_post(path, data, status=303):
    global cookie
    c = HTTPConnection("127.0.0.1", 8787, timeout=10)
    try:
        headers = {
            "Host": "127.0.0.1:8787",
            "Origin": origin,
            "Cookie": cookie,
            "Content-Type": "application/x-www-form-urlencoded",
        }
        c.request("POST", path, urlencode(data), headers)
        r = c.getresponse()
        body = r.read().decode()
        assert r.status == status, (path, r.status, body[:200])
        if status == 303 and r.getheader("Set-Cookie"):
            cookie = r.getheader("Set-Cookie").split(";")[0]
        return body
    finally:
        c.close()


def admin_get(path="/"):
    c = HTTPConnection("127.0.0.1", 8787, timeout=10)
    try:
        c.request("GET", path, headers={"Host": "127.0.0.1:8787", "Cookie": cookie})
        r = c.getresponse()
        body = r.read().decode()
        assert r.status == 200, (path, r.status)
        return body
    finally:
        c.close()


def create_token(name):
    html = admin_post("/tokens/create", {"name": name}, status=200)
    m = re.search(r'<code id="token">(smh_[0-9a-f]{64})</code>', html)
    assert m, html
    return m.group(1)


def mcp_call(token, payload, timeout=10):
    c = HTTPConnection("127.0.0.1", 8787, timeout=timeout)
    try:
        headers = {
            "Host": "127.0.0.1:8787",
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        }
        c.request("POST", "/mcp", json.dumps(payload), headers)
        r = c.getresponse()
        body = r.read().decode()
        assert r.status == 200, (r.status, body)
        return json.loads(body)
    finally:
        c.close()


def wait_dashboard_contains(needle, timeout=6.0):
    deadline = monotonic() + timeout
    while monotonic() < deadline:
        html = admin_get("/")
        if needle in html:
            return html
        sleep(0.1)
    raise AssertionError(f"dashboard never contained {needle!r}")


with TemporaryDirectory() as directory:
    root = Path(directory)
    dir_a = root / "dir_a"
    dir_b = root / "dir_b"
    dir_local = root / "dir_local"
    for d, fname in [(dir_a, "a.txt"), (dir_b, "b.txt"), (dir_local, "local.txt")]:
        d.mkdir(parents=True)
        (d / fname).write_text("ok")

    keys = root / "keys"

    with hub(directory) as (_, port, fp):
        admin_post("/login", {"user": "admin", "password": password})
        tok_one = create_token("ai-one")
        tok_two = create_token("ai-two")

        # 1. Locally disabled plugin cannot be overridden by dashboard enable.
        with client(keys, port, "dev-local", fp, allow_dir=dir_local, disable_plugins=("files",)) as (_, expect_local):
            code = expect_local("PAIR ").split()[1]
            admin_post("/approve", {"code": code})
            expect_local("ONLINE dev-local")

            wait_dashboard_contains("data-plugin='files' data-sync='local-disabled' data-actual='off' data-local='off'")

            # Dashboard tries to enable files; local restriction must still win.
            admin_post("/plugins/toggle", {"device": "dev-local", "plugin": "files", "enabled": "1"})
            wait_dashboard_contains("data-plugin='files' data-sync='local-disabled' data-actual='off' data-local='off'")

            res_files = mcp_call(tok_one, {
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "list_files", "arguments": {"device": "dev-local"}}
            })
            assert res_files["result"]["isError"] is True, res_files
            assert "disabled locally" in res_files["result"]["content"][0]["text"]

            plugs = mcp_call(tok_one, {
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "list_plugins", "arguments": {"device": "dev-local"}}
            })
            plist = {p["name"]: p for p in json.loads(plugs["result"]["content"][0]["text"])}
            assert plist["files"]["local_enabled"] is False
            assert plist["files"]["hub_enabled"] is True
            assert plist["files"]["enabled"] is False
            assert plist["sysinfo"]["enabled"] is True

            res_info = mcp_call(tok_one, {
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {"name": "device_info", "arguments": {"device": "dev-local"}}
            })
            assert res_info["result"]["isError"] is False, res_info

        # 2 & 3. Concurrent requests across integrations/devices + unresponsive device isolation.
        with client(keys, port, "dev-a", fp, allow_dir=dir_a) as (proc_a, expect_a), \
             client(keys, port, "dev-b", fp, allow_dir=dir_b) as (proc_b, expect_b):
            admin_post("/approve", {"code": expect_a("PAIR ").split()[1]})
            expect_a("ONLINE dev-a")
            admin_post("/approve", {"code": expect_b("PAIR ").split()[1]})
            expect_b("ONLINE dev-b")
            wait_dashboard_contains("files:synced:on")

            # Simultaneous requests from two integrations targeting different devices.
            def call_a(idx):
                r = mcp_call(tok_one, {
                    "jsonrpc": "2.0", "id": 100 + idx, "method": "tools/call",
                    "params": {"name": "list_files", "arguments": {"device": "dev-a"}}
                })
                assert r["result"]["isError"] is False, r
                entries = json.loads(r["result"]["content"][0]["text"])
                assert entries == [{"kind": "file", "name": "a.txt"}], entries

            def call_b(idx):
                r = mcp_call(tok_two, {
                    "jsonrpc": "2.0", "id": 200 + idx, "method": "tools/call",
                    "params": {"name": "list_files", "arguments": {"device": "dev-b"}}
                })
                assert r["result"]["isError"] is False, r
                entries = json.loads(r["result"]["content"][0]["text"])
                assert entries == [{"kind": "file", "name": "b.txt"}], entries

            with ThreadPoolExecutor(max_workers=6) as pool:
                futs = []
                for i in range(4):
                    futs.append(pool.submit(call_a, i))
                    futs.append(pool.submit(call_b, i))
                for f in futs:
                    f.result()

            # Freeze dev-a completely; verify dev-b and dashboard stay fast while dev-a times out.
            suspend_process(proc_a.pid)
            try:
                with ThreadPoolExecutor(max_workers=2) as pool:
                    hung_fut = pool.submit(
                        mcp_call,
                        tok_one,
                        {
                            "jsonrpc": "2.0", "id": 300, "method": "tools/call",
                            "params": {"name": "list_files", "arguments": {"device": "dev-a"}}
                        },
                        12,
                    )
                    sleep(0.3)

                    t0 = monotonic()
                    ok_b = mcp_call(tok_two, {
                        "jsonrpc": "2.0", "id": 301, "method": "tools/call",
                        "params": {"name": "list_files", "arguments": {"device": "dev-b"}}
                    })
                    b_ms = (monotonic() - t0) * 1000
                    assert ok_b["result"]["isError"] is False, ok_b
                    assert json.loads(ok_b["result"]["content"][0]["text"]) == [{"kind": "file", "name": "b.txt"}]
                    assert b_ms < 1500, f"dev-b blocked by frozen dev-a ({b_ms:.1f} ms)"

                    t1 = monotonic()
                    dash_html = admin_get("/")
                    dash_ms = (monotonic() - t1) * 1000
                    assert "dev-b" in dash_html
                    assert dash_ms < 1500, f"dashboard blocked by frozen dev-a ({dash_ms:.1f} ms)"

                    hung_res = hung_fut.result()
                    assert hung_res["result"]["isError"] is True, hung_res
                    assert "timed out" in hung_res["result"]["content"][0]["text"]

                    # Explicit sync failure recorded when toggling plugin on unresponsive device.
                    admin_post("/plugins/toggle", {"device": "dev-a", "plugin": "files", "enabled": "0"})
                    wait_dashboard_contains("files:sync-failed")
            finally:
                resume_process(proc_a.pid)

            # 4a. Persist plugin state across CLIENT restart.
            admin_post("/plugins/toggle", {"device": "dev-b", "plugin": "files", "enabled": "0"})
            wait_dashboard_contains("files:synced:off")

        # dev-b exited; start a fresh client process for dev-b and verify reconnect sync restores files=off.
        with client(keys, port, "dev-b", fp, allow_dir=dir_b) as (_, expect_b2):
            expect_b2("ONLINE dev-b")
            wait_dashboard_contains("files:synced:off")
            plugs_b = mcp_call(tok_two, {
                "jsonrpc": "2.0", "id": 401, "method": "tools/call",
                "params": {"name": "list_plugins", "arguments": {"device": "dev-b"}}
            })
            pmap = {p["name"]: p for p in json.loads(plugs_b["result"]["content"][0]["text"])}
            assert pmap["files"]["hub_enabled"] is False, pmap
            assert pmap["files"]["enabled"] is False, pmap

            blocked_b = mcp_call(tok_two, {
                "jsonrpc": "2.0", "id": 402, "method": "tools/call",
                "params": {"name": "list_files", "arguments": {"device": "dev-b"}}
            })
            assert blocked_b["result"]["isError"] is True, blocked_b

    # 4b. Persist plugin state across SERVER restart.
    with hub(directory, port=port) as (_, _, fp2):
        assert fp2 == fp
        admin_post("/login", {"user": "admin", "password": password})
        with client(keys, port, "dev-b", fp2, allow_dir=dir_b) as (_, expect_b3):
            expect_b3("ONLINE dev-b")
            wait_dashboard_contains("files:synced:off")
            plugs_b2 = mcp_call(tok_two, {
                "jsonrpc": "2.0", "id": 501, "method": "tools/call",
                "params": {"name": "list_plugins", "arguments": {"device": "dev-b"}}
            })
            pmap2 = {p["name"]: p for p in json.loads(plugs_b2["result"]["content"][0]["text"])}
            assert pmap2["files"]["hub_enabled"] is False, pmap2
            assert pmap2["files"]["enabled"] is False, pmap2

            blocked_b2 = mcp_call(tok_two, {
                "jsonrpc": "2.0", "id": 502, "method": "tools/call",
                "params": {"name": "list_files", "arguments": {"device": "dev-b"}}
            })
            assert blocked_b2["result"]["isError"] is True, blocked_b2

            info_b2 = mcp_call(tok_two, {
                "jsonrpc": "2.0", "id": 503, "method": "tools/call",
                "params": {"name": "device_info", "arguments": {"device": "dev-b"}}
            })
            assert info_b2["result"]["isError"] is False, info_b2

print("Milestone 2.5 architecture refinement tests passed")
