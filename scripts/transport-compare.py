"""Milestone 3 transport comparison: raw TLS vs WebSocket-over-TLS (WSS) on setup, latency, and recovery."""
from contextlib import contextmanager
from http.client import HTTPConnection
from pathlib import Path
from queue import Queue
from statistics import median
from subprocess import PIPE, Popen
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic, sleep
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
def client(key_dir, port, name, fingerprint, allow_dir, transport):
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
            assert line is not None, f"EOF waiting for {prefix} ({name}/{transport})"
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


def create_token(name):
    html = admin_post("/tokens/create", {"name": name}, status=200)
    m = re.search(r'<code id="token">(smh_[0-9a-f]{64})</code>', html)
    assert m, html
    return m.group(1)


def mcp_call(token, payload):
    c = HTTPConnection("127.0.0.1", 8787, timeout=10)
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


def measure_rtt(token, device, samples=20):
    rtts = []
    for i in range(samples):
        t0 = monotonic()
        res = mcp_call(
            token,
            {
                "jsonrpc": "2.0",
                "id": 100 + i,
                "method": "tools/call",
                "params": {"name": "list_files", "arguments": {"device": device}},
            },
        )
        rtts.append((monotonic() - t0) * 1000.0)
        assert res["result"]["isError"] is False, res
    rtts.sort()
    return median(rtts), rtts[int(len(rtts) * 0.95)]


with TemporaryDirectory() as directory:
    root = Path(directory)
    dir_tls = root / "dir_tls"
    dir_ws = root / "dir_ws"
    dir_tls.mkdir(parents=True)
    dir_ws.mkdir(parents=True)
    (dir_tls / "tls.txt").write_text("ok")
    (dir_ws / "ws.txt").write_text("ok")
    keys = root / "keys"

    with hub(directory) as (srv1, port, fp):
        admin_post("/login", {"user": "admin", "password": password})
        tok1 = create_token("assistant-1")
        tok2 = create_token("assistant-2")

        with client(keys, port, "dev-tls", fp, dir_tls, "tls") as (_, exp_tls), \
             client(keys, port, "dev-ws", fp, dir_ws, "ws") as (_, exp_ws):
            admin_post("/approve", {"code": exp_tls("PAIR ").split()[1]})
            exp_tls("ONLINE dev-tls")
            admin_post("/approve", {"code": exp_ws("PAIR ").split()[1]})
            exp_ws("ONLINE dev-ws")

            # Both AI assistants access dev-ws without re-pairing.
            for idx, tok in enumerate((tok1, tok2), start=1):
                r = mcp_call(
                    tok,
                    {
                        "jsonrpc": "2.0",
                        "id": idx,
                        "method": "tools/call",
                        "params": {"name": "list_files", "arguments": {"device": "dev-ws"}},
                    },
                )
                assert r["result"]["isError"] is False, r
                assert json.loads(r["result"]["content"][0]["text"]) == [{"kind": "file", "name": "ws.txt"}]

            tls_med, tls_p95 = measure_rtt(tok1, "dev-tls")
            ws_med, ws_p95 = measure_rtt(tok2, "dev-ws")

            # Restart hub to compare automatic drop/reconnect recovery for both transports.
            srv1.kill()
            srv1.wait(timeout=5)
            t_restart = monotonic()
            with hub(directory, port=port) as (_, _, fp2):
                assert fp2 == fp
                admin_post("/login", {"user": "admin", "password": password})
                exp_tls("ONLINE dev-tls")
                rec_tls_ms = (monotonic() - t_restart) * 1000.0
                exp_ws("ONLINE dev-ws")
                rec_ws_ms = (monotonic() - t_restart) * 1000.0

                # Verify both work immediately after reconnect.
                for dev, fname in [("dev-tls", "tls.txt"), ("dev-ws", "ws.txt")]:
                    r = mcp_call(
                        tok1,
                        {
                            "jsonrpc": "2.0",
                            "id": 99,
                            "method": "tools/call",
                            "params": {"name": "list_files", "arguments": {"device": dev}},
                        },
                    )
                    assert r["result"]["isError"] is False, r
                    assert json.loads(r["result"]["content"][0]["text"]) == [{"kind": "file", "name": fname}]

                # Verify live revocation over WSS.
                admin_post("/revoke", {"code": "dev-ws"})
                for _ in range(30):
                    after = mcp_call(
                        tok1,
                        {
                            "jsonrpc": "2.0",
                            "id": 100,
                            "method": "tools/call",
                            "params": {"name": "list_files", "arguments": {"device": "dev-ws"}},
                        },
                    )
                    if after["result"]["isError"]:
                        break
                    sleep(0.1)
                assert after["result"]["isError"] is True, after

    mode = "threaded" if "--threaded" in sys.argv else "tokio"
    print(
        f"TRANSPORT_COMPARE mode={mode} "
        f"tls_med_ms={tls_med:.2f} tls_p95_ms={tls_p95:.2f} tls_reconnect_ms={rec_tls_ms:.1f} "
        f"ws_med_ms={ws_med:.2f} ws_p95_ms={ws_p95:.2f} ws_reconnect_ms={rec_ws_ms:.1f}"
    )
