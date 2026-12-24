"""Run after cargo build with the local dashboard port free."""
from http.client import HTTPConnection
from pathlib import Path
from socket import create_connection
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
def hub(directory):
    p = Popen([exe, "127.0.0.1:0", "--dashboard"], cwd=directory, env=env,
              stdout=PIPE, text=True)
    try:
        line = p.stdout.readline()
        assert line.startswith("LISTENING ")
        yield p, int(line.split(":")[-1])
    finally:
        p.kill()
        p.wait(timeout=5)
        p.stdout.close()


def page(host="127.0.0.1:8787", status=200, path="/", secret=password, source=origin):
    global cookie
    c = HTTPConnection("127.0.0.1", 8787, timeout=5)
    try:
        headers = {"Host": host, "Cookie": cookie}
        if path == "/":
            c.request("GET", "/", headers=headers)
        else:
            headers.update({"Origin": source, "Content-Type": "application/x-www-form-urlencoded"})
            c.request("POST", path, urlencode(dict(user="admin", password=secret)) if path == "/login" else "", headers)
        response = c.getresponse()
        assert response.status == status, response.status
        if status == 303:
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
    with hub(directory) as (server, port):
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
        assert "Waiting for a named client" in page()
        page("example.invalid", 404)
        with create_connection(("127.0.0.1", port), timeout=5) as s:
            s.sendall(b"DEVICE" + b"office".ljust(32, b"\0"))
            assert s.makefile("rb").readline() == b"OK\n"
            html = page()
            assert "office" in html and "1 online" in html
            server.kill()
            server.wait(timeout=5)
    with hub(directory):
        logged_out = page()
        assert "Administrator sign-in" in logged_out and "office" not in logged_out
        page(status=303, path="/login")
        html = page()
        assert "office" in html and "0 online" in html and ">Offline<" in html
        page(status=303, path="/logout")
        for _ in range(5):
            page(status=401, path="/login", secret="wrong")
        page(status=429, path="/login")
print("Dashboard authentication and persistence passed")
