"""Run after cargo build. Exercise the actual client and hub on loopback."""
import subprocess
import sys
import threading
from pathlib import Path
from queue import Queue

BIN = Path(__file__).resolve().parents[1] / "target" / "debug"
EXT = ".exe" if sys.platform == "win32" else ""


def start(role, *args):
    proc = subprocess.Popen(
        [BIN / ("smh-" + role + EXT), *args],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
    )
    lines = Queue()

    def read():
        for line in proc.stdout:
            lines.put(line.strip())
        lines.put(None)

    threading.Thread(target=read, daemon=True).start()
    return proc, lines


def expect(lines, prefix):
    while True:
        line = lines.get(timeout=30)
        if line is None:
            raise RuntimeError("process exited before " + prefix)
        print(line, flush=True)
        if line.startswith(prefix):
            return line


def stop(proc):
    if proc.poll() is None:
        proc.kill()
    proc.wait(timeout=5)


def check(*flags):
    server, log = start("server", "127.0.0.1:0", *flags)
    processes = [server]
    try:
        addr = expect(log, "LISTENING ").split()[1]
        client, events = start("client", addr, "office")
        processes.append(client)
        expect(events, "ONLINE office")
        duplicate, output = start("client", addr, "office")
        processes.append(duplicate)
        if "registration rejected" not in expect(output, "Error: "):
            raise RuntimeError("unexpected rejection")
        if duplicate.wait(timeout=5) == 0:
            raise RuntimeError("duplicate accepted")
        stop(server)
        expect(events, "OFFLINE ")
        expect(events, "OFFLINE ")
        replacement, log = start("server", addr, *flags)
        processes.append(replacement)
        expect(log, "LISTENING ")
        expect(events, "ONLINE office")
        print("Recovered with client PID", client.pid, flush=True)
    finally:
        for proc in reversed(processes):
            stop(proc)


if __name__ == "__main__":
    check()
    check("--threaded")
