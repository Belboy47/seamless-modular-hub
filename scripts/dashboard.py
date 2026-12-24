"""Run after cargo build with the local dashboard port free."""
from http.client import HTTPConnection
from pathlib import Path
from queue import Queue
from threading import Thread
from time import sleep
from subprocess import Popen, PIPE
from tempfile import TemporaryDirectory
from contextlib import contextmanager
import sys
import os
import secrets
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
        assert line.startswith("LISTENING ")
        fp_line = p.stdout.readline().strip()
        assert fp_line.startswith("HUB_FINGERPRINT "), fp_line
        fp = fp_line.split()[1]
        assert len(fp) == 64
        yield p, int(line.split(":")[-1]), fp
    finally:
        p.kill()
        p.wait(timeout=5)
        p.stdout.close()


@contextmanager
def client(directory, port, fingerprint=None):
    binary = exe.with_name(exe.name.replace("server", "client"))
    cmd = [binary, f"127.0.0.1:{port}", "office"]
    if fingerprint is not None:
        cmd.extend(["--hub-fingerprint", fingerprint])
    p = Popen(cmd,
              env=dict(os.environ, SMH_KEY_DIR=str(directory)),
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


def page(host="127.0.0.1:8787", status=200, path="/", secret=password, source=origin, code=None):
    global cookie
    c = HTTPConnection("127.0.0.1", 8787, timeout=5)
    try:
        headers = {"Host": host, "Cookie": cookie}
        if path == "/" or path.startswith("/pair"):
            c.request("GET", path, headers=headers)
        else:
            headers.update({"Origin": source, "Content-Type": "application/x-www-form-urlencoded"})
            data = dict(user="admin", password=secret) if path.startswith("/login") else {}
            if code:
                data = dict(code=code)
            c.request("POST", path, urlencode(data), headers)
        response = c.getresponse()
        assert response.status == status, response.status
        if path.startswith("/login?") and status == 303:
            assert response.getheader("Location") == path.replace("/login", "/pair")
        if status == 303 and response.getheader("Set-Cookie"):
            value = response.getheader("Set-Cookie")
            assert "HttpOnly" in value and "SameSite=Strict" in value
            cookie = value.split(";")[0]
        return response.read().decode()
    finally:
        c.close()


with TemporaryDirectory() as directory:
    missing = Popen([exe, "127.0.0.1:0", "--dashboard"], cwd=directory,
                    env=dict(env, SMH_ADMIN_PASSWORD=""), stderr=PIPE)
    try:
        assert missing.wait(timeout=5) != 0
        assert b"SMH_ADMIN_PASSWORD" in missing.stderr.read()
    finally:
        missing.kill()
        missing.wait()
    with hub(directory) as (server, port, fp):
        assert "Administrator sign-in" in page()
        page(status=403, path="/login", source="https://example.invalid")
        page(status=401, path="/login", secret="wrong")
        page(status=303, path="/login")
        old = cookie
        page(status=303, path="/logout")
        cookie = old
        assert "Administrator sign-in" in page()
        page(status=303, path="/login")
        assert cookie != old
        home = page()
        assert "Waiting for a named client" in home and fp in home
        page("example.invalid", 404)
        # Wrong hub fingerprint must fail immediately without pinning.
        with client(directory, port, "0" * 64) as (proc, _):
            assert proc.wait(timeout=5) != 0
        # Plain TCP client without pin or fingerprint must fail against TLS hub.
        with client(directory, port) as (proc, _):
            assert proc.wait(timeout=8) != 0
        with client(directory, port, fp) as (proc, expect):
            code = expect("PAIR ").split()[1]
            link = "/pair?code=" + code
            assert expect("http") == origin + link
            page(status=303, path="/logout")
            assert "Administrator sign-in" in page(path=link)
            page(status=403, path="/approve", code=code)
            page(status=303, path="/login?code=" + code)
            assert "Pair office?" in page(path=link)
            assert "Pair office?" in page(path=link.lower())
            assert "Enter the code" in page(path="/pair")
            assert "0 online" in page() and "Revoke" not in page()
            page(status=403, path="/approve", code=code, source="https://example.invalid")
            page(status=303, path="/approve", code=code)
            page(status=409, path="/approve", code=code)
            expect("ONLINE office")
            html = page()
            assert "office" in html and "1 online" in html
            server.kill()
            server.wait(timeout=5)
    with hub(directory, port) as (_, _, fp2):
        assert fp2 == fp
        logged_out = page()
        assert "Administrator sign-in" in logged_out and "office" not in logged_out
        page(status=303, path="/login")
        html = page()
        assert "office" in html and "0 online" in html and ">Offline<" in html
        # Conflicting supplied fingerprint against existing pin must fail.
        with client(directory, port, "F" * 64) as (proc, _):
            assert proc.wait(timeout=5) != 0
        # Different device key with valid hub fingerprint must be rejected.
        with client(Path(directory)/"other", port, fp) as (proc, _):
            assert proc.wait(timeout=5) != 0
        # Reconnect using persisted pin without passing --hub-fingerprint.
        with client(directory, port) as (proc, expect):
            expect("ONLINE office")
            page(status=303, path="/revoke", code="office")
            for _ in range(30):
                if "0 online" in page():
                    break
                sleep(.1)
            assert "0 online" in page() and "Unpaired" in page()
            code = expect("PAIR ").split()[1]
            page(status=303, path="/deny", code=code)
            assert proc.wait(timeout=5) != 0
        page(status=303, path="/logout")
        for _ in range(5):
            page(status=401, path="/login", secret="wrong")
        page(status=429, path="/login")
    # Impostor hub (fresh identity on the same port) must be rejected by pinned client.
    with TemporaryDirectory() as rogue_dir:
        with hub(rogue_dir, port) as (_, _, rogue_fp):
            assert rogue_fp != fp
            with client(directory, port) as (proc, _):
                assert proc.wait(timeout=5) != 0
print("Dashboard authentication, TLS pinning and persistence passed")
