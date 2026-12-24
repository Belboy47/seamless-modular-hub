"""Run from the workspace root after cargo build --release. Requires psutil."""
import csv
import os
import socket
import subprocess
import sys
from time import perf_counter as now, sleep

import psutil


def exchange(s, request, expected):
    s.sendall(request)
    data = bytearray()
    while len(data) < len(expected):
        chunk = s.recv(len(expected) - len(data))
        if not chunk:
            raise EOFError("early disconnect")
        data.extend(chunk)
    if data != expected:
        raise ValueError(data)


def connect(port):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    exchange(s, b"HELLO\n", b"OK\n")
    return s


def ping(s):
    exchange(s, b"PING\n", b"PONG\n")


def cpu(p):
    t = p.cpu_times()
    return t.user + t.system


def measure(mode, n):
    exe = "target/release/smh-server" + (".exe" if os.name == "nt" else "")
    args = [exe, "127.0.0.1:0"]
    if mode == "threads":
        args.append("--threaded")
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, text=True)
    sockets = []
    try:
        port = int(proc.stdout.readline().strip().split(":")[-1])
        p = psutil.Process(proc.pid)
        for _ in range(n):
            sockets.append(connect(port))
        for s in sockets:
            ping(s)
        sleep(.2)
        p.cpu_percent()
        sleep(1)
        idle = p.cpu_percent()
        rss = p.memory_info().rss / 2**20
        threads = p.num_threads()
        times = []
        before = cpu(p)
        for i in range(5000):
            s = sockets[i % n]
            start = now()
            ping(s)
            times.append((now() - start) * 1e6)
        busy_ms = (cpu(p) - before) * 1000
        times.sort()
        start = now()
        for s in sockets[::2]:
            s.close()
        for i in range(0, n, 2):
            sockets[i] = connect(port)
        recovery = (now() - start) * 1000
        for s in sockets:
            ping(s)
        return [mode, n, threads, round(rss, 2), idle, round(busy_ms, 2),
                round(times[2499], 2), round(times[4949], 2), round(recovery, 3)]
    finally:
        for s in sockets:
            s.close()
        proc.kill()
        proc.wait()
        proc.stdout.close()


if __name__ == "__main__":
    out = csv.writer(sys.stdout, lineterminator="\n")
    out.writerow("run mode sessions threads rss_mib idle_cpu_pct ping_cpu_ms p50_us p99_us replace_ms".split())
    for run in range(1, 4):
        for count in (1, 10, 100, 1000):
            for mode in ("tokio", "threads")[::1 if run % 2 else -1]:
                out.writerow([run] + measure(mode, count))
                sys.stdout.flush()
