"""End-to-end core readiness test: external plugin relay, ACLs, hub toggle, and message restart recovery."""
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
origin = "http" + "://127.0.0.1:8787"
cookie = ""

repo_root = Path(__file__).resolve().parents[1]
exe = repo_root / "target/debug/smh-server"
if sys.platform == "win32":
    exe = exe.with_suffix(".exe")
plugins_dir = repo_root / "plugins"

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
def client(directory, port, fingerprint):
    binary = exe.with_name(exe.name.replace("server", "client"))
    cmd = [binary, f"127.0.0.1:{port}", "office", "--hub-fingerprint", fingerprint,
           "--plugin-dir", str(plugins_dir)]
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


def admin_api(method, path, payload=None, expected=200):
    c = HTTPConnection("127.0.0.1", 8787, timeout=5)
    try:
        headers = {"Host": "127.0.0.1:8787", "Origin": origin, "Cookie": cookie}
        body = None
        if payload is not None:
            body = json.dumps(payload)
            headers["Content-Type"] = "application/json"
        c.request(method, path, body, headers)
        r = c.getresponse()
        raw = r.read().decode()
        assert r.status == expected, (path, r.status, raw)
        return json.loads(raw) if raw else {}
    finally:
        c.close()


def mcp_call(token, req_id, method, params=None):
    c = HTTPConnection("127.0.0.1", 8787, timeout=8)
    try:
        body = json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}})
        c.request("POST", "/mcp", body, {
            "Host": "127.0.0.1:8787",
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        })
        r = c.getresponse()
        raw = r.read().decode()
        assert r.status == 200, (method, r.status, raw)
        return json.loads(raw)
    finally:
        c.close()


def create_token(name, devices="*", plugins="*", agents=""):
    html = admin_post("/tokens/create", {
        "name": name,
        "devices": devices,
        "plugins": plugins,
        "agents": agents,
    }, status=200)
    m = re.search(r"(smh_[0-9a-f]{64})", html)
    assert m, f"token not found in response for {name}"
    return m.group(1)


with TemporaryDirectory() as tmp:
    # Phase 1: External plugin discovery, generic MCP call_plugin_tool, ACLs, hub toggle, and in-flight message
    with hub(tmp) as (_, port, fp):
        admin_post("/login", {"user": "admin", "password": password})
        with client(tmp, port, fp) as (_, expect):
            code = expect("PAIR ").split()[1]
            admin_post("/approve", {"code": code})
            expect("ONLINE office")
            sleep(0.5)

            full_tok = create_token("full_bot", devices="*", plugins="*")
            sys_only_tok = create_token("sys_only_bot", devices="office", plugins="sysinfo")

            # 1. Generic external plugin invocation works
            r1 = mcp_call(full_tok, 1, "tools/call", {
                "name": "call_plugin_tool",
                "arguments": {
                    "device": "office",
                    "plugin": "demo_echo",
                    "op": "word_count",
                    "args": {"text": "relay only core works"},
                },
            })
            assert r1["result"]["isError"] is False, r1
            payload1 = json.loads(r1["result"]["content"][0]["text"])
            assert payload1["words"] == 4, payload1

            # 2. Plugin ACL blocks unauthorized external plugin AND cross-plugin op smuggling
            r2 = mcp_call(sys_only_tok, 2, "tools/call", {
                "name": "call_plugin_tool",
                "arguments": {"device": "office", "plugin": "demo_echo", "op": "word_count", "args": {"text": "no"}},
            })
            assert r2["result"]["isError"] is True, r2
            assert "not allowed to use plugin" in r2["result"]["content"][0]["text"], r2

            r3 = mcp_call(sys_only_tok, 3, "tools/call", {
                "name": "call_plugin_tool",
                "arguments": {"device": "office", "plugin": "sysinfo", "op": "word_count", "args": {"text": "smuggle"}},
            })
            assert r3["result"]["isError"] is True, r3
            assert "does not support operation" in r3["result"]["content"][0]["text"], r3

            # 3. Reserved control op rejected with -32602
            r4 = mcp_call(full_tok, 4, "tools/call", {
                "name": "call_plugin_tool",
                "arguments": {"device": "office", "plugin": "demo_echo", "op": "set_plugin", "args": {}},
            })
            assert r4["error"]["code"] == -32602, r4

            # 4. Hub policy toggle disables and re-enables external plugin
            admin_post("/plugins/toggle", {"device": "office", "plugin": "demo_echo", "enabled": "0"})
            r5 = mcp_call(full_tok, 5, "tools/call", {
                "name": "call_plugin_tool",
                "arguments": {"device": "office", "plugin": "demo_echo", "op": "echo", "args": {"text": "blocked"}},
            })
            assert r5["result"]["isError"] is True, r5
            assert "disabled by hub policy" in r5["result"]["content"][0]["text"], r5

            admin_post("/plugins/toggle", {"device": "office", "plugin": "demo_echo", "enabled": "1"})
            r6 = mcp_call(full_tok, 6, "tools/call", {
                "name": "call_plugin_tool",
                "arguments": {"device": "office", "plugin": "demo_echo", "op": "echo", "args": {"text": "back"}},
            })
            assert r6["result"]["isError"] is False, r6

        # 5. Send message, poll to 'delivered' (unacked), then abruptly kill hub
        admin_api("POST", "/api/agents/register", {"agent_id": "agent-send", "display_name": "Sender", "adapter_kind": "mock"}, expected=201)
        admin_api("POST", "/api/agents/register", {"agent_id": "agent-recv", "display_name": "Receiver", "adapter_kind": "mock"}, expected=201)
        admin_api("POST", "/api/messages/send", {
            "message_id": "msg-crash-requeue-1",
            "from_agent": "agent-send",
            "to_agent": "agent-recv",
            "payload": {"ping": 1},
            "max_retries": 2,
            "retry_backoff_secs": 0,
        }, expected=200)
        polled = admin_api("POST", "/api/messages/poll", {"agent_id": "agent-recv", "limit": 5})
        assert len(polled) == 1 and polled[0]["state"] == "delivered", polled

    # Phase 2: Restart hub on same SQLite DB; unacked delivered message must be requeued & redelivered
    cookie = ""
    with hub(tmp):
        admin_post("/login", {"user": "admin", "password": password})
        polled2 = admin_api("POST", "/api/messages/poll", {"agent_id": "agent-recv", "limit": 5})
        assert len(polled2) == 1, polled2
        assert polled2[0]["message_id"] == "msg-crash-requeue-1", polled2
        assert polled2[0]["attempt_count"] == 2, polled2

mode = sys.argv[1] if len(sys.argv) > 1 else "tokio"
print(f"CORE_READINESS_E2E_PASS {mode}")
