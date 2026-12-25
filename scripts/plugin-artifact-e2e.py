"""End-to-end test for bounded, requester-bound plugin binary artifact transfer.

Uses a temporary synthetic external plugin (no real screen capture or GUI input) to verify:
1. Multi-chunk binary transfer (100 KiB) with per-chunk and whole-artifact SHA-256 verification.
2. Exact 32 KiB single-chunk boundary transfer.
3. Oversized (> 8 MiB) staged artifact rejection without crashing the client.
4. Staged path-traversal filename rejection.
5. Cross-integration denial (same device + plugin ACLs, bearer artifact_id alone is insufficient).
6. Cross-plugin denial (wrong plugin for valid owner + artifact_id).
7. Reserved op rejection (call_plugin_tool cannot invoke read_artifact directly).
8. Hub policy disable denial on an already-staged artifact.
9. TTL expiry cleanup and rejection (SMH_ARTIFACT_TTL_SECS=1).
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

exe = Path(__file__).resolve().parents[1] / "target/debug/smh-server"
if sys.platform == "win32":
    exe = exe.with_suffix(".exe")

SYNTH_PLUGIN_PY = r'''import json
import os
import sys
from pathlib import Path

req = json.loads(sys.stdin.readline())
op = req.get("op")
args = req.get("args") or {}

if op == "init":
    print(json.dumps({"ok": True, "result": {"initialized": True}}))
elif op == "health":
    print(json.dumps({"ok": True, "result": {"status": "healthy", "detail": "synthetic-ok"}}))
elif op == "shutdown":
    print(json.dumps({"ok": True, "result": {"shutdown": True}}))
elif op == "make_blob":
    stage_dir = os.environ.get("SMH_ARTIFACT_STAGING_DIR")
    if not stage_dir:
        print(json.dumps({"ok": False, "error": "missing SMH_ARTIFACT_STAGING_DIR"}))
        sys.exit(0)
    size = int(args.get("size", 1024))
    seed = int(args.get("seed", 7))
    filename = str(args.get("filename", "fixture.png"))
    mime_type = str(args.get("mime_type", "image/png"))
    if args.get("skip_write"):
        out_name = filename
    else:
        payload = bytes(((i * 31 + seed) & 0xFF) for i in range(size))
        (Path(stage_dir) / filename).write_bytes(payload)
        out_name = filename
    print(json.dumps({
        "ok": True,
        "result": {
            "width": 1280,
            "height": 720,
            "smh_artifact_stage": {
                "file": out_name,
                "mime_type": mime_type,
            },
        },
    }))
else:
    print(json.dumps({"ok": False, "error": f"unknown op: {op}"}))
'''


def write_synth_plugin(plugins_dir: Path):
    pdir = plugins_dir / "synth-bin"
    pdir.mkdir(parents=True, exist_ok=True)
    (pdir / "synth_plugin.py").write_text(SYNTH_PLUGIN_PY, encoding="utf-8")
    manifest = {
        "id": "synth_bin",
        "version": "0.1.0",
        "api_version": 1,
        "min_hub_version": "0.1.0",
        "description": "Synthetic binary fixture plugin for artifact transfer E2E tests",
        "operations": ["make_blob"],
        "command": [sys.executable, "synth_plugin.py"],
    }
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
def client(directory, port, fingerprint, plugins_dir, ttl_secs=None):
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
    c_env = dict(os.environ, SMH_KEY_DIR=str(directory))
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


def read_all_chunks(token, device, plugin, artifact_id, chunk_size=32768):
    buf = bytearray()
    offset = 0
    chunks = 0
    artifact_sha = None
    while True:
        resp = mcp_call(
            token,
            {
                "jsonrpc": "2.0",
                "id": 1000 + chunks,
                "method": "tools/call",
                "params": {
                    "name": "read_plugin_artifact",
                    "arguments": {
                        "device": device,
                        "plugin": plugin,
                        "artifact_id": artifact_id,
                        "offset": offset,
                        "max_bytes": chunk_size,
                    },
                },
            },
        )
        assert resp["result"]["isError"] is False, resp
        data = json.loads(resp["result"]["content"][0]["text"])
        raw = base64.b64decode(data["data_base64"])
        assert len(raw) == data["chunk_bytes"], (len(raw), data["chunk_bytes"])
        assert hashlib.sha256(raw).hexdigest() == data["chunk_sha256"]
        assert data["offset"] == offset
        buf.extend(raw)
        offset = data["next_offset"]
        artifact_sha = data["artifact_sha256"]
        chunks += 1
        if data["eof"]:
            assert offset == data["total_bytes"]
            break
    assert hashlib.sha256(buf).hexdigest() == artifact_sha
    return bytes(buf), chunks


def run_main_checks():
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        plugins_dir = root / "plugins"
        write_synth_plugin(plugins_dir)

        with hub(root) as (_, port, fp):
            for _ in range(50):
                try:
                    admin_post("/login", {"user": "admin", "password": password})
                    break
                except OSError:
                    sleep(0.05)

            tok_a = issue_token("agent_a", devices="office", plugins="synth_bin,sysinfo")
            tok_b = issue_token("agent_b", devices="office", plugins="synth_bin,sysinfo")

            with client(root / "keys", port, fp, plugins_dir) as (_, expect):
                code = expect("PAIR ").split()[1]
                admin_post("/approve", {"code": code})
                expect("ONLINE office")

                # 1. Multi-chunk transfer (100 KiB -> 4 chunks of 32 KiB, 32 KiB, 32 KiB, 4 KiB)
                size_multi = 100 * 1024
                expected_multi = bytes(((i * 31 + 11) & 0xFF) for i in range(size_multi))
                stage_resp = mcp_call(
                    tok_a,
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {
                            "name": "call_plugin_tool",
                            "arguments": {
                                "device": "office",
                                "plugin": "synth_bin",
                                "op": "make_blob",
                                "args": {"size": size_multi, "seed": 11, "mime_type": "image/png"},
                            },
                        },
                    },
                )
                assert stage_resp["result"]["isError"] is False, stage_resp
                payload = json.loads(stage_resp["result"]["content"][0]["text"])
                assert "smh_artifact_stage" not in payload
                assert payload["width"] == 1280
                art = payload["artifact"]
                assert art["total_bytes"] == size_multi
                assert art["max_chunk_bytes"] == 32768
                assert art["sha256"] == hashlib.sha256(expected_multi).hexdigest()

                reassembled, chunk_count = read_all_chunks(
                    tok_a, "office", "synth_bin", art["artifact_id"]
                )
                assert chunk_count == 4, chunk_count
                assert reassembled == expected_multi

                # 2. Exact 32 KiB boundary (single chunk, eof=True)
                size_exact = 32 * 1024
                expected_exact = bytes(((i * 31 + 19) & 0xFF) for i in range(size_exact))
                exact_resp = mcp_call(
                    tok_a,
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {
                            "name": "call_plugin_tool",
                            "arguments": {
                                "device": "office",
                                "plugin": "synth_bin",
                                "op": "make_blob",
                                "args": {"size": size_exact, "seed": 19},
                            },
                        },
                    },
                )
                assert exact_resp["result"]["isError"] is False, exact_resp
                exact_art = json.loads(exact_resp["result"]["content"][0]["text"])["artifact"]
                exact_bytes, exact_chunks = read_all_chunks(
                    tok_a, "office", "synth_bin", exact_art["artifact_id"]
                )
                assert exact_chunks == 1, exact_chunks
                assert exact_bytes == expected_exact

                # 3. Cross-integration denial (tok_b has identical device+plugin ACLs!)
                cross_owner = mcp_call(
                    tok_b,
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {
                            "name": "read_plugin_artifact",
                            "arguments": {
                                "device": "office",
                                "plugin": "synth_bin",
                                "artifact_id": art["artifact_id"],
                            },
                        },
                    },
                )
                assert cross_owner["result"]["isError"] is True, cross_owner
                assert "unauthorized" in cross_owner["result"]["content"][0]["text"]

                # 4. Cross-plugin denial (tok_a requests its own artifact under sysinfo)
                cross_plugin = mcp_call(
                    tok_a,
                    {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {
                            "name": "read_plugin_artifact",
                            "arguments": {
                                "device": "office",
                                "plugin": "sysinfo",
                                "artifact_id": art["artifact_id"],
                            },
                        },
                    },
                )
                assert cross_plugin["result"]["isError"] is True, cross_plugin
                assert "unauthorized" in cross_plugin["result"]["content"][0]["text"]

                # 5. Reserved op protection on call_plugin_tool
                reserved = mcp_call(
                    tok_a,
                    {
                        "jsonrpc": "2.0",
                        "id": 5,
                        "method": "tools/call",
                        "params": {
                            "name": "call_plugin_tool",
                            "arguments": {
                                "device": "office",
                                "plugin": "synth_bin",
                                "op": "read_artifact",
                                "args": {"artifact_id": art["artifact_id"]},
                            },
                        },
                    },
                )
                assert "error" in reserved and reserved["error"]["code"] == -32602, reserved

                # 6. Path-traversal staged filename rejection
                trav = mcp_call(
                    tok_a,
                    {
                        "jsonrpc": "2.0",
                        "id": 6,
                        "method": "tools/call",
                        "params": {
                            "name": "call_plugin_tool",
                            "arguments": {
                                "device": "office",
                                "plugin": "synth_bin",
                                "op": "make_blob",
                                "args": {"filename": "../escape.bin", "skip_write": True},
                            },
                        },
                    },
                )
                assert trav["result"]["isError"] is True, trav
                assert "invalid staged artifact filename" in trav["result"]["content"][0]["text"]

                # 7. Oversized artifact (> 8 MiB) rejected cleanly
                oversized = mcp_call(
                    tok_a,
                    {
                        "jsonrpc": "2.0",
                        "id": 7,
                        "method": "tools/call",
                        "params": {
                            "name": "call_plugin_tool",
                            "arguments": {
                                "device": "office",
                                "plugin": "synth_bin",
                                "op": "make_blob",
                                "args": {"size": (8 * 1024 * 1024) + 1, "seed": 3},
                            },
                        },
                    },
                )
                assert oversized["result"]["isError"] is True, oversized
                assert "exceeds maximum size" in oversized["result"]["content"][0]["text"]

                # 8. Hub policy disable blocks reading an already-staged artifact
                admin_post("/plugins/toggle", {"device": "office", "plugin": "synth_bin", "enabled": "0"})
                policy_denied = mcp_call(
                    tok_a,
                    {
                        "jsonrpc": "2.0",
                        "id": 8,
                        "method": "tools/call",
                        "params": {
                            "name": "read_plugin_artifact",
                            "arguments": {
                                "device": "office",
                                "plugin": "synth_bin",
                                "artifact_id": art["artifact_id"],
                            },
                        },
                    },
                )
                assert policy_denied["result"]["isError"] is True, policy_denied
                assert "disabled by hub policy" in policy_denied["result"]["content"][0]["text"]


def run_expiry_check():
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        plugins_dir = root / "plugins"
        write_synth_plugin(plugins_dir)

        with hub(root) as (_, port, fp):
            for _ in range(50):
                try:
                    admin_post("/login", {"user": "admin", "password": password})
                    break
                except OSError:
                    sleep(0.05)

            tok = issue_token("ttl_agent", devices="office", plugins="synth_bin")
            with client(root / "keys", port, fp, plugins_dir, ttl_secs=1) as (_, expect):
                code = expect("PAIR ").split()[1]
                admin_post("/approve", {"code": code})
                expect("ONLINE office")

                stage_resp = mcp_call(
                    tok,
                    {
                        "jsonrpc": "2.0",
                        "id": 20,
                        "method": "tools/call",
                        "params": {
                            "name": "call_plugin_tool",
                            "arguments": {
                                "device": "office",
                                "plugin": "synth_bin",
                                "op": "make_blob",
                                "args": {"size": 256, "seed": 5},
                            },
                        },
                    },
                )
                assert stage_resp["result"]["isError"] is False, stage_resp
                art_id = json.loads(stage_resp["result"]["content"][0]["text"])["artifact"]["artifact_id"]

                sleep(1.5)
                expired = mcp_call(
                    tok,
                    {
                        "jsonrpc": "2.0",
                        "id": 21,
                        "method": "tools/call",
                        "params": {
                            "name": "read_plugin_artifact",
                            "arguments": {
                                "device": "office",
                                "plugin": "synth_bin",
                                "artifact_id": art_id,
                            },
                        },
                    },
                )
                assert expired["result"]["isError"] is True, expired
                assert "expired" in expired["result"]["content"][0]["text"]


if __name__ == "__main__":
    run_main_checks()
    run_expiry_check()
    print("plugin-artifact-e2e ok")
