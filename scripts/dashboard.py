"""Run after cargo build with the local dashboard port free."""
from http.client import HTTPConnection
from pathlib import Path
from socket import create_connection
from subprocess import Popen, PIPE
from tempfile import TemporaryDirectory
from contextlib import contextmanager
import sys

exe = Path(__file__).resolve().parents[1] / "target/debug/smh-server"
if sys.platform == "win32":
    exe = exe.with_suffix(".exe")


@contextmanager
def hub(directory):
    p = Popen([exe, "127.0.0.1:0", "--dashboard"], cwd=directory,
              stdout=PIPE, text=True)
    try:
        line = p.stdout.readline()
        assert line.startswith("LISTENING ")
        yield p, int(line.split(":")[-1])
    finally:
        p.kill()
        p.wait(timeout=5)
        p.stdout.close()


def page(host="127.0.0.1:8787", status=200):
    c = HTTPConnection("127.0.0.1", 8787, timeout=5)
    try:
        c.request("GET", "/", headers={"Host": host})
        response = c.getresponse()
        assert response.status == status
        return response.read().decode()
    finally:
        c.close()


with TemporaryDirectory() as directory:
    with hub(directory) as (server, port):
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
        html = page()
        assert "office" in html and "0 online" in html and ">Offline<" in html
print("Dashboard smoke test passed")
