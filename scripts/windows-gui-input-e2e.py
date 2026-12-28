"""End-to-end test for Windows-first interactive input plugin (windows_gui_input).

Draft updated for GUI-068D (baseline 73b5a8c):
- Parameterizes binary paths (--profile / --bin-dir / --*-bin / SMH_BIN_DIR)
  while preserving target/debug defaults and extra server args (e.g. --threaded).
- Reuses existing fixtures and covers current verified mock behavior for:
  1. Default-deny across local device, hub policy, legacy wildcard ACLs, and
     isolation from windows_gui_read permissions.
  2. Local operator consent gate (SMH_GUI_INPUT_CONSENT=1) and live stop-file.
  3. Bounded mouse_move, mouse_click, mouse_scroll, key_press, type_text,
     focus_window, set_clipboard_text/get_clipboard_text (desktop scope),
     input_batch, guarded_batch (safe synthetic target-scoped mutex), and
     owner_bound session lifetime fail-closed checks.
  4. Typed/clipboard text never appears in MCP responses or hub audit_log.
  5. Mid-operation focus-loss release, occlusion/cursor guards, hub disable,
     and token revocation.
  6. Optional --include-proposed checks (OFF by default) for unimplemented
     fixes tracked in separate tasks; default run relies ONLY on baseline 73b5a8c.

Uses SMH_WINDOWS_GUI_INPUT_MOCK=1 synthetic fixtures ONLY (never injects real
mouse/keyboard events or touches real desktops).
"""
import argparse
import json
import os
import re
import secrets
import socket
import sqlite3
import sys
from contextlib import contextmanager
from http.client import HTTPConnection
from pathlib import Path
from queue import Empty, Queue
from subprocess import PIPE, Popen
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic, sleep
from urllib.parse import urlencode

password = secrets.token_urlsafe(32)
env = dict(os.environ, SMH_ADMIN_USER="admin", SMH_ADMIN_PASSWORD=password)
RESERVED_LIVE_PORT = 8787
DASHBOARD_PORT = 0
DASHBOARD_HOST = "127.0.0.1:0"
ORIGIN = "http" + "://127.0.0.1:0"
cookie = ""

repo_root = Path(__file__).resolve().parents[1]
exe = repo_root / "target/debug/smh-server"
client_exe = repo_root / "target/debug/smh-client"
input_plugin_exe = repo_root / "target/debug/smh-plugin-windows-gui-input"
read_plugin_exe = repo_root / "target/debug/smh-plugin-windows-gui-read"
if sys.platform == "win32":
    exe = exe.with_suffix(".exe")
    client_exe = client_exe.with_suffix(".exe")
    input_plugin_exe = input_plugin_exe.with_suffix(".exe")
    read_plugin_exe = read_plugin_exe.with_suffix(".exe")

SERVER_EXTRA_ARGS: list[str] = []
INCLUDE_PROPOSED = False
INCLUDE_EXTRA_INPUT_E2E = False
INCLUDE_UIA_INPUT_E2E = False
CHECK_ONLY = False
REQUESTED_DASHBOARD_PORT = 0


def validate_dashboard_port(port: int) -> int:
    if not (0 <= port <= 65535):
        raise ValueError(f"dashboard port out of range: {port}")
    if port == RESERVED_LIVE_PORT:
        raise ValueError(f"refusing live SSH dashboard port {RESERVED_LIVE_PORT}; use 0 or an isolated loopback port")
    return port


def reserve_loopback_port(requested: int = 0) -> int:
    validate_dashboard_port(requested)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", requested))
        port = s.getsockname()[1]
    return validate_dashboard_port(port)


def parse_dashboard_listening_line(line: str, expected_port: int = 0) -> int:
    parts = line.strip().split()
    if len(parts) != 2 or parts[0] != "DASHBOARD_LISTENING":
        raise ValueError(f"invalid DASHBOARD_LISTENING line: {line!r}")
    addr = parts[1]
    if not addr.startswith("127.0.0.1:"):
        raise ValueError(f"dashboard bound off IPv4 loopback 127.0.0.1: {addr!r}")
    port_str = addr.split(":", 1)[1]
    if not port_str.isdigit():
        raise ValueError(f"invalid dashboard port in {addr!r}")
    port = int(port_str)
    if port == 0 or port > 65535 or port == RESERVED_LIVE_PORT:
        raise ValueError(f"disallowed dashboard bound port: {port}")
    if expected_port and port != expected_port:
        raise ValueError(f"dashboard bound port {port} != expected {expected_port}")
    return port


def set_dashboard_port(port: int) -> None:
    global DASHBOARD_PORT, DASHBOARD_HOST, ORIGIN
    DASHBOARD_PORT = validate_dashboard_port(port)
    DASHBOARD_HOST = f"127.0.0.1:{DASHBOARD_PORT}"
    ORIGIN = "http" + f"://{DASHBOARD_HOST}"


def resolve_repo_root(explicit: str | None) -> Path:
    candidate_raw = explicit or os.environ.get("SMH_REPO_ROOT")
    if candidate_raw:
        root = Path(candidate_raw).resolve()
    else:
        root = Path(__file__).resolve().parents[1]
    for rel in ("plugins/windows-gui-input/plugin.json", "plugins/windows-gui-read/plugin.json"):
        if not (root / rel).exists():
            raise FileNotFoundError(
                f"missing manifest {root / rel}; pass --repo-root <SMH repo root> or set SMH_REPO_ROOT"
            )
    return root


def resolve_bin_path(base_dir: Path, name: str) -> Path:
    p = base_dir / name
    return p.with_suffix(".exe") if sys.platform == "win32" else p


def configure_binaries(args: argparse.Namespace) -> None:
    global repo_root, exe, client_exe, REQUESTED_DASHBOARD_PORT, input_plugin_exe, read_plugin_exe, SERVER_EXTRA_ARGS, INCLUDE_PROPOSED, INCLUDE_EXTRA_INPUT_E2E, INCLUDE_UIA_INPUT_E2E, CHECK_ONLY
    repo_root = resolve_repo_root(args.repo_root)
    profile = args.profile or os.environ.get("SMH_E2E_PROFILE") or "debug"
    bin_dir_raw = args.bin_dir or os.environ.get("SMH_BIN_DIR")
    base_dir = Path(bin_dir_raw).resolve() if bin_dir_raw else (repo_root / "target" / profile)
    port_raw = args.dashboard_port if args.dashboard_port is not None else int(os.environ.get("SMH_DASHBOARD_PORT", "0"))
    REQUESTED_DASHBOARD_PORT = validate_dashboard_port(port_raw)
    set_dashboard_port(REQUESTED_DASHBOARD_PORT)
    CHECK_ONLY = bool(args.check_only)

    exe = Path(args.server_bin) if args.server_bin else resolve_bin_path(base_dir, "smh-server")
    client_exe = Path(args.client_bin) if args.client_bin else resolve_bin_path(base_dir, "smh-client")
    input_plugin_exe = (
        Path(args.input_plugin_bin)
        if args.input_plugin_bin
        else resolve_bin_path(base_dir, "smh-plugin-windows-gui-input")
    )
    read_plugin_exe = (
        Path(args.read_plugin_bin)
        if args.read_plugin_bin
        else resolve_bin_path(base_dir, "smh-plugin-windows-gui-read")
    )
    SERVER_EXTRA_ARGS = list(args.server_arg or [])
    INCLUDE_PROPOSED = bool(args.include_proposed)
    INCLUDE_EXTRA_INPUT_E2E = bool(args.include_extra_input_e2e)
    INCLUDE_UIA_INPUT_E2E = bool(args.include_uia_input_e2e)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="SMH windows_gui_input mock E2E test", allow_abbrev=False)
    parser.add_argument(
        "--profile",
        choices=("debug", "staging-opt", "release"),
        default=None,
        help="Cargo build profile directory under target/ (default: debug or SMH_E2E_PROFILE).",
    )
    parser.add_argument(
        "--bin-dir",
        default=None,
        help="Explicit directory containing smh-server, smh-client, and plugin binaries (or SMH_BIN_DIR).",
    )
    parser.add_argument("--server-bin", default=None, help="Explicit path to smh-server binary.")
    parser.add_argument("--client-bin", default=None, help="Explicit path to smh-client binary.")
    parser.add_argument(
        "--input-plugin-bin",
        default=None,
        help="Explicit path to smh-plugin-windows-gui-input binary.",
    )
    parser.add_argument(
        "--read-plugin-bin",
        default=None,
        help="Explicit path to smh-plugin-windows-gui-read binary.",
    )
    parser.add_argument(
        "--server-arg",
        action="append",
        default=[],
        help="Extra argument forwarded to smh-server (repeatable, e.g. --server-arg=--threaded).",
    )
    parser.add_argument(
        "--repo-root",
        default=None,
        help="Explicit SMH repository root containing plugins/ and target/ (or SMH_REPO_ROOT).",
    )
    parser.add_argument(
        "--dashboard-port",
        type=int,
        default=None,
        help="Isolated loopback dashboard port (default: 0 for OS-assigned; refuses live port 8787).",
    )
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="Validate CLI, repo-root manifests, binary paths, and isolated port reservation without running binaries.",
    )
    parser.add_argument(
        "--include-proposed",
        action="store_true",
        help="Also run checks for unverified proposed fixes from other tasks (OFF by default).",
    )
    parser.add_argument(
        "--include-extra-input-e2e",
        action="store_true",
        help="Also run GUI-076D mock E2E checks for get_clipboard_text and mouse_drag (OFF by default).",
    )
    parser.add_argument(
        "--include-uia-input-e2e",
        action="store_true",
        help="Also run GUI-080D mock E2E checks for all 9 target-directed uia_* ops on hwnd 1002 (OFF by default).",
    )
    return parser.parse_args(argv)


def setup_plugins_dir(plugins_dir: Path):
    for folder, src_rel, bin_path in [
        ("windows-gui-input", "plugins/windows-gui-input/plugin.json", input_plugin_exe),
        ("windows-gui-read", "plugins/windows-gui-read/plugin.json", read_plugin_exe),
    ]:
        pdir = plugins_dir / folder
        pdir.mkdir(parents=True, exist_ok=True)
        manifest = json.loads((repo_root / src_rel).read_text(encoding="utf-8"))
        manifest["command"] = [str(bin_path)]
        (pdir / "plugin.json").write_text(json.dumps(manifest), encoding="utf-8")


HUB_STARTUP_TIMEOUT_S = 10.0
HUB_STARTUP_MAX_LINES = 16


def terminate_process_bounded(proc, timeout_s: float = 5.0) -> None:
    if proc.poll() is None:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=timeout_s)
    except Exception:
        pass
    for stream in (getattr(proc, "stdout", None), getattr(proc, "stderr", None)):
        if stream is not None:
            try:
                stream.close()
            except Exception:
                pass


def read_hub_startup(
    proc,
    timeout_s: float = HUB_STARTUP_TIMEOUT_S,
    expected_dash_port: int = 0,
    max_lines: int = HUB_STARTUP_MAX_LINES,
) -> tuple[int, int, str]:
    q: Queue[str | None] = Queue()

    def _reader() -> None:
        try:
            for raw in proc.stdout:
                q.put(raw.strip())
        except (OSError, ValueError):
            pass
        finally:
            q.put(None)

    Thread(target=_reader, name="smh-hub-stdout-reader", daemon=True).start()
    deadline = monotonic() + timeout_s
    listen_line = None
    dash_line = None
    fp_line = None
    lines_seen = 0
    while lines_seen < max_lines:
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise TimeoutError(f"timed out waiting for smh-server startup after {timeout_s:.1f}s")
        try:
            cur = q.get(timeout=remaining)
        except Empty as exc:
            raise TimeoutError(f"timed out waiting for smh-server startup after {timeout_s:.1f}s") from exc
        if cur is None:
            break
        lines_seen += 1
        if cur.startswith("LISTENING "):
            listen_line = cur
        elif cur.startswith("DASHBOARD_LISTENING "):
            dash_line = cur
        elif cur.startswith("HUB_FINGERPRINT "):
            fp_line = cur
        if listen_line and dash_line and fp_line:
            break

    missing = []
    if listen_line is None:
        missing.append("LISTENING")
    if dash_line is None:
        missing.append("DASHBOARD_LISTENING")
    if fp_line is None:
        missing.append("HUB_FINGERPRINT")
    if missing:
        raise RuntimeError(
            f"smh-server exited or exceeded {max_lines} startup lines without: {', '.join(missing)}"
        )

    listen_parts = listen_line.split()
    if len(listen_parts) != 2 or not listen_parts[1].startswith("127.0.0.1:"):
        raise ValueError(f"invalid LISTENING line (expected 127.0.0.1:<port>): {listen_line!r}")
    rpc_port_str = listen_parts[1].split(":", 1)[1]
    if not rpc_port_str.isdigit():
        raise ValueError(f"invalid RPC port in LISTENING line: {listen_line!r}")
    rpc_port = int(rpc_port_str)
    if rpc_port == 0 or rpc_port > 65535:
        raise ValueError(f"out-of-range RPC port in LISTENING line: {rpc_port}")

    dash_port = parse_dashboard_listening_line(dash_line, expected_dash_port)

    fp_parts = fp_line.split()
    if len(fp_parts) != 2 or not fp_parts[1]:
        raise ValueError(f"invalid HUB_FINGERPRINT line: {fp_line!r}")
    return rpc_port, dash_port, fp_parts[1]


@contextmanager
def hub(directory, port=0, startup_timeout_s: float = HUB_STARTUP_TIMEOUT_S):
    hub_env = dict(env, SMH_DASHBOARD_ADDR=DASHBOARD_HOST)
    p = Popen(
        [str(exe), f"127.0.0.1:{port}", "--dashboard", *SERVER_EXTRA_ARGS],
        cwd=directory,
        env=hub_env,
        stdout=PIPE,
        text=True,
    )
    try:
        rpc_port, bound_dash_port, fp = read_hub_startup(
            p,
            timeout_s=startup_timeout_s,
            expected_dash_port=REQUESTED_DASHBOARD_PORT,
        )
        set_dashboard_port(bound_dash_port)
        yield p, rpc_port, fp
    finally:
        terminate_process_bounded(p, timeout_s=5)

@contextmanager
def client(directory, port, fingerprint, plugins_dir, extra_args=None, extra_env=None):
    cmd = [
        client_exe,
        f"127.0.0.1:{port}",
        "office",
        "--hub-fingerprint",
        fingerprint,
        "--plugin-dir",
        str(plugins_dir),
    ]
    if extra_args:
        cmd.extend(extra_args)
    c_env = dict(
        os.environ,
        SMH_KEY_DIR=str(directory),
        SMH_WINDOWS_GUI_INPUT_MOCK="1",
        SMH_WINDOWS_GUI_MOCK="1",
    )
    for k in (
        "SMH_GUI_INPUT_SCOPE",
        "SMH_GUI_INPUT_CONSENT",
        "SMH_GUI_INPUT_STOP",
        "SMH_GUI_INPUT_STOP_FILE",
        "SMH_GUI_INPUT_EXPIRES_AT",
        "SMH_GUI_INPUT_EXPIRES_FILE",
        "SMH_GUI_INPUT_SESSION_OWNER_FILE",
        "SMH_GUI_INPUT_ALLOWED_HWND",
        "SMH_GUI_INPUT_ALLOWED_PID",
        "SMH_GUI_INPUT_ALLOW_NATIVE",
        "SMH_MOCK_INPUT_FAIL_AFTER_EVENTS",
        "SMH_MOCK_INPUT_OCCLUDED_BY",
        "SMH_MOCK_INPUT_CURSOR_OVERRIDE",
    ):
        c_env.pop(k, None)
    if extra_env:
        c_env.update(extra_env)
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
        terminate_process_bounded(p, timeout_s=5)


def admin_post(path, data, status=303):
    global cookie
    c = HTTPConnection("127.0.0.1", DASHBOARD_PORT, timeout=5)
    try:
        headers = {
            "Host": DASHBOARD_HOST,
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
    c = HTTPConnection("127.0.0.1", DASHBOARD_PORT, timeout=15)
    try:
        headers = {
            "Host": DASHBOARD_HOST,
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


def call_input(token, op, args=None, req_id=10, expected_status=200):
    return mcp_call(
        token,
        {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {
                "name": "call_plugin_tool",
                "arguments": {
                    "device": "office",
                    "plugin": "windows_gui_input",
                    "op": op,
                    "args": args or {},
                },
            },
        },
        expected_status=expected_status,
    )


TARGET_1001 = {
    "hwnd": 1001,
    "expected_pid": 4242,
    "expected_title": "SMH Synthetic Main Window",
    "expected_class": "SmhMockWindow",
    "expected_bounds_px": {"x": 100, "y": 120, "width": 320, "height": 240},
}


def run_checks():
    for label, path in [
        ("smh-server", exe),
        ("smh-client", client_exe),
        ("smh-plugin-windows-gui-input", input_plugin_exe),
        ("smh-plugin-windows-gui-read", read_plugin_exe),
    ]:
        assert path.exists(), f"missing {label} binary at {path}"

    if CHECK_ONLY:
        print(f"check-only OK: repo_root={repo_root} dashboard={DASHBOARD_HOST} exe={exe}")
        return

    with TemporaryDirectory(prefix="smh-gui-input-e2e-") as tmp:
        root = Path(tmp)
        plugins_dir = root / "plugins"
        setup_plugins_dir(plugins_dir)
        stop_file = root / "STOP_INPUT"
        owner_file = root / "owner.json"

        with hub(root) as (_, port, fp):
            for _ in range(50):
                try:
                    admin_post("/login", {"user": "admin", "password": password})
                    break
                except OSError:
                    sleep(0.05)

            tok_wild = issue_token("legacy_wild", devices="*", plugins="*")
            tok_wild_dev = issue_token("input_wild_dev", devices="*", plugins="windows_gui_input")
            tok_read_only = issue_token("gui_reader", devices="office", plugins="windows_gui_read")
            tok_input = issue_token("gui_operator", devices="office", plugins="windows_gui_input")

            # Phase 1: Default-deny (local disabled, hub disabled, wildcard/read-only isolation).
            with client(root / "keys", port, fp, plugins_dir) as (_, expect):
                code = expect("PAIR ").split()[1]
                admin_post("/approve", {"code": code})
                expect("ONLINE office")

                for tok_denied in (tok_wild, tok_wild_dev, tok_read_only):
                    r = call_input(tok_denied, "session_status", req_id=1)
                    assert r["result"]["isError"] is True, r

                r_hub = call_input(tok_input, "session_status", req_id=2)
                assert r_hub["result"]["isError"] is True, r_hub
                assert "disabled by hub policy" in r_hub["result"]["content"][0]["text"].lower()

                admin_post("/plugins/toggle", {"device": "office", "plugin": "windows_gui_input", "enabled": "1"})
                r_loc = call_input(tok_input, "session_status", req_id=3)
                assert r_loc["result"]["isError"] is True, r_loc
                assert "disabled" in r_loc["result"]["content"][0]["text"].lower()

            # Phase 2: Local --enable-plugin WITHOUT SMH_GUI_INPUT_CONSENT=1 -> mutating ops fail closed.
            with client(
                root / "keys",
                port,
                fp,
                plugins_dir,
                extra_args=["--enable-plugin", "windows_gui_input"],
            ) as (_, expect):
                expect("ONLINE office")
                st = call_input(tok_input, "session_status", req_id=10)
                assert st["result"]["isError"] is False, st
                st_data = json.loads(st["result"]["content"][0]["text"])
                assert st_data["consent_granted"] is False
                assert st_data["backend"] == "mock_synthetic"

                r_nc = call_input(
                    tok_input,
                    "mouse_move",
                    {"target": TARGET_1001, "x": 10, "y": 10},
                    req_id=11,
                )
                assert r_nc["result"]["isError"] is True, r_nc
                assert "consent" in r_nc["result"]["content"][0]["text"].lower()

            # Phase 3: Full consented synthetic session (window scope) + stop-file + bounds + zero text logging.
            with client(
                root / "keys",
                port,
                fp,
                plugins_dir,
                extra_args=["--enable-plugin", "windows_gui_input"],
                extra_env={
                    "SMH_GUI_INPUT_CONSENT": "1",
                    "SMH_GUI_INPUT_STOP_FILE": str(stop_file),
                },
            ) as (_, expect):
                expect("ONLINE office")

                for tok_denied in (tok_wild, tok_wild_dev, tok_read_only):
                    r = call_input(tok_denied, "mouse_move", {"target": TARGET_1001, "x": 5, "y": 5}, req_id=19)
                    assert r["result"]["isError"] is True, r

                r_fw = call_input(tok_input, "focus_window", {"hwnd": 1001, "expected_pid": 4242}, req_id=191)
                assert r_fw["result"]["isError"] is False, r_fw

                r_mv = call_input(tok_input, "mouse_move", {"target": TARGET_1001, "x": 15, "y": 25}, req_id=20)
                assert r_mv["result"]["isError"] is False, r_mv
                mv_data = json.loads(r_mv["result"]["content"][0]["text"])
                assert mv_data["screen_px"] == {"x": 115, "y": 145}

                r_ck = call_input(
                    tok_input,
                    "mouse_click",
                    {"target": TARGET_1001, "x": 20, "y": 30, "button": "left", "clicks": 2},
                    req_id=21,
                )
                assert r_ck["result"]["isError"] is False, r_ck

                r_sc = call_input(
                    tok_input,
                    "mouse_scroll",
                    {"target": TARGET_1001, "x": 20, "y": 30, "delta_y": -120},
                    req_id=22,
                )
                assert r_sc["result"]["isError"] is False, r_sc

                r_kp = call_input(
                    tok_input,
                    "key_press",
                    {"target": TARGET_1001, "key": "enter", "modifiers": ["ctrl"], "repeat": 2},
                    req_id=23,
                )
                assert r_kp["result"]["isError"] is False, r_kp

                secret_text = "TopSecret_日本語_999"
                r_tx = call_input(
                    tok_input,
                    "type_text",
                    {"target": TARGET_1001, "text": secret_text},
                    req_id=24,
                )
                assert r_tx["result"]["isError"] is False, r_tx
                assert secret_text not in json.dumps(r_tx)
                tx_data = json.loads(r_tx["result"]["content"][0]["text"])
                assert tx_data["chars_typed"] == len(secret_text)

                # Current baseline: clipboard ops require desktop scope (denied in window scope).
                r_clip_win = call_input(tok_input, "set_clipboard_text", {"text": "nope"}, req_id=241)
                assert r_clip_win["result"]["isError"] is True, r_clip_win

                # Current baseline: guarded_batch safe mock checks (target-scoped test mutex only).
                gb_ok = call_input(
                    tok_input,
                    "guarded_batch",
                    {
                        "target": TARGET_1001,
                        "use_tx_mutex": True,
                        "tx_mutex_scope": "target",
                        "steps": [{"op": "assert_window", "title_exact": TARGET_1001["expected_title"]}],
                    },
                    req_id=242,
                )
                assert gb_ok["result"]["isError"] is False, gb_ok
                gb_ok_data = json.loads(gb_ok["result"]["content"][0]["text"])
                assert gb_ok_data["status"] == "completed", gb_ok_data
                assert gb_ok_data["tx_mutex_scope"] == "target", gb_ok_data
                assert gb_ok_data["tx_mutex_name"] == "Local\\smh_gui_tx_1001_4242", gb_ok_data
                assert gb_ok_data["uses_session_global_input"] is False, gb_ok_data

                gb_wrong_title = call_input(
                    tok_input,
                    "guarded_batch",
                    {
                        "target": TARGET_1001,
                        "target_title_exact": "Definitely Wrong Title",
                        "steps": [{"op": "assert_window"}],
                    },
                    req_id=243,
                )
                assert gb_wrong_title["result"]["isError"] is False, gb_wrong_title
                wt_data = json.loads(gb_wrong_title["result"]["content"][0]["text"])
                assert wt_data["status"] == "session_denied", wt_data
                assert wt_data["mutated"] is False, wt_data
                if INCLUDE_PROPOSED:
                    # Proposed fix (not yet in baseline 73b5a8c): tx_mutex telemetry on build_failure.
                    assert "tx_mutex_scope" in wt_data, wt_data

                for gb_bad_args, needle in [
                    (
                        {"target": TARGET_1001, "tx_mutex_scope": "bogus", "steps": [{"op": "assert_window"}]},
                        "tx_mutex_scope",
                    ),
                    (
                        {"target": TARGET_1001, "steps": [{"op": "not_a_real_op"}]},
                        "unsupported op",
                    ),
                    (
                        {"target": TARGET_1001, "steps": [{"op": "assert_window", "delay_ms": 99999}]},
                        "delay_ms",
                    ),
                    (
                        {"target": TARGET_1001, "steps": [{"op": "uia_invoke_guarded", "selector": {"role": "Button"}}]},
                        "selector",
                    ),
                ]:
                    r_gb_bad = call_input(tok_input, "guarded_batch", gb_bad_args, req_id=244)
                    assert r_gb_bad["result"]["isError"] is True, (gb_bad_args, r_gb_bad)
                    assert needle in r_gb_bad["result"]["content"][0]["text"].lower(), (gb_bad_args, r_gb_bad)

                # input_batch structural rejections (paste-phase shape enforced upfront).
                for ib_bad_steps, needle in [
                    (
                        [
                            {"op": "key_press", "args": {"key": "v", "modifiers": ["ctrl"]}},
                            {"op": "mouse_click", "args": {"x": 5, "y": 5, "button": "left"}},
                        ],
                        "paste",
                    ),
                    (
                        [
                            {"op": "focus_window"},
                            {"op": "mouse_click", "args": {"x": 5, "y": 5, "button": "left"}},
                            {"op": "focus_window"},
                        ],
                        "focus_window",
                    ),
                    (
                        [{"op": "focus_window", "delay_ms": 500}],
                        "delay_ms",
                    ),
                ]:
                    r_ib_bad = call_input(
                        tok_input,
                        "input_batch",
                        {"target": TARGET_1001, "steps": ib_bad_steps},
                        req_id=245,
                    )
                    assert r_ib_bad["result"]["isError"] is True, (ib_bad_steps, r_ib_bad)
                    assert needle in r_ib_bad["result"]["content"][0]["text"].lower(), (ib_bad_steps, r_ib_bad)

                # Verify hub SQLite audit log NEVER recorded the typed text.
                db_path = root / "smh.sqlite3"
                assert db_path.exists(), f"missing hub sqlite db at {db_path}"
                if db_path.exists():
                    con = sqlite3.connect(str(db_path))
                    rows = con.execute("SELECT detail FROM audit_log").fetchall()
                    con.close()
                    for (detail,) in rows:
                        assert "TopSecret" not in (detail or ""), f"typed text leaked into audit_log: {detail}"

                # Negative target/focus/elevation/bounds/shortcut/forbidden-op checks.
                for op_name, op_args, needle in [
                    ("focus_window", {"hwnd": 1001, "expected_pid": 9999}, "pid mismatch"),
                    ("mouse_move", {"target": {"hwnd": 1002, "expected_pid": 4343}, "x": 5, "y": 5}, "foreground"),
                    ("mouse_move", {"target": {"hwnd": 1003, "expected_pid": 4444}, "x": 0, "y": 0}, "minimized"),
                    ("mouse_move", {"target": {"hwnd": 1006, "expected_pid": 4747}, "x": 5, "y": 5}, "hidden"),
                    ("mouse_move", {"target": {"hwnd": 1008, "expected_pid": 4949}, "x": 5, "y": 5}, "elevated"),
                    ("mouse_move", {"target": TARGET_1001, "x": 999, "y": 5}, "outside target window bounds"),
                    ("mouse_scroll", {"target": TARGET_1001, "x": 5, "y": 5, "delta_y": 5000}, "scroll delta"),
                    ("mouse_scroll", {"target": TARGET_1001, "x": 5, "y": 5, "delta_y": -9223372036854775808}, "scroll delta"),
                    ("key_press", {"target": TARGET_1001, "key": "delete", "modifiers": ["ctrl", "alt"]}, "ctrl+alt+delete"),
                    ("key_press", {"target": TARGET_1001, "key": "l", "modifiers": ["win"]}, "win"),
                    ("type_text", {"target": TARGET_1001, "text": "x" * 300}, "exceeds maximum"),
                    ("clipboard_read", {}, "does not support operation"),
                ]:
                    r_bad = call_input(tok_input, op_name, op_args, req_id=30)
                    assert r_bad["result"]["isError"] is True, (op_name, r_bad)
                    assert needle in r_bad["result"]["content"][0]["text"].lower(), (op_name, r_bad)

                # Live emergency stop file immediately halts input without restarting client.
                stop_file.write_text("STOP\n", encoding="utf-8")
                r_stop = call_input(tok_input, "mouse_move", {"target": TARGET_1001, "x": 5, "y": 5}, req_id=31)
                assert r_stop["result"]["isError"] is True, r_stop
                assert "stopped by local operator" in r_stop["result"]["content"][0]["text"].lower()
                stop_file.unlink()

                # Hub policy disable immediately blocks windows_gui_input.
                admin_post("/plugins/toggle", {"device": "office", "plugin": "windows_gui_input", "enabled": "0"})
                r_dis = call_input(tok_input, "mouse_move", {"target": TARGET_1001, "x": 5, "y": 5}, req_id=32)
                assert r_dis["result"]["isError"] is True, r_dis
                admin_post("/plugins/toggle", {"device": "office", "plugin": "windows_gui_input", "enabled": "1"})

                # Token revocation immediately blocks subsequent calls with HTTP 401.
                admin_post("/tokens/revoke", {"name": "gui_operator"})
                call_input(tok_input, "mouse_move", {"target": TARGET_1001, "x": 5, "y": 5}, req_id=33, expected_status=401)

            # Phase 3b: Desktop-scope synthetic clipboard round-trip & privacy check.
            tok_input2 = issue_token("gui_operator_2", devices="office", plugins="windows_gui_input")
            with client(
                root / "keys",
                port,
                fp,
                plugins_dir,
                extra_args=["--enable-plugin", "windows_gui_input"],
                extra_env={
                    "SMH_GUI_INPUT_SCOPE": "desktop",
                    "SMH_GUI_INPUT_CONSENT": "1",
                    "SMH_GUI_INPUT_STOP_FILE": str(stop_file),
                },
            ) as (_, expect):
                expect("ONLINE office")
                clip_secret = "ClipSecret_Line1\nLine2_😀"
                r_set_clip = call_input(tok_input2, "set_clipboard_text", {"text": clip_secret}, req_id=34)
                assert r_set_clip["result"]["isError"] is False, r_set_clip
                assert clip_secret not in json.dumps(r_set_clip), "clipboard text echoed in set_clipboard_text"

                r_clip_nul = call_input(tok_input2, "set_clipboard_text", {"text": "bad\x00nul"}, req_id=35)
                assert r_clip_nul["result"]["isError"] is True, r_clip_nul
                assert "nul" in r_clip_nul["result"]["content"][0]["text"].lower(), r_clip_nul

                if INCLUDE_EXTRA_INPUT_E2E:
                    run_extra_input_e2e_checks(tok_input2, call_input, clip_secret)
                if INCLUDE_UIA_INPUT_E2E:
                    run_uia_input_e2e_checks(tok_input2, call_input)

                if INCLUDE_PROPOSED:
                    # Proposed fix (not yet in baseline 73b5a8c): reject target-scoped mutex for global ops.
                    r_scope_fix = call_input(
                        tok_input2,
                        "guarded_batch",
                        {
                            "target": TARGET_1001,
                            "use_tx_mutex": True,
                            "tx_mutex_scope": "target",
                            "steps": [{"op": "set_clipboard_text", "args": {"text": "x"}}],
                        },
                        req_id=36,
                    )
                    assert r_scope_fix["result"]["isError"] is True or json.loads(
                        r_scope_fix["result"]["content"][0]["text"]
                    )["status"] != "completed", r_scope_fix

            # Phase 4: Mid-operation failure / focus change releases all held keys cleanly.
            with client(
                root / "keys",
                port,
                fp,
                plugins_dir,
                extra_args=["--enable-plugin", "windows_gui_input"],
                extra_env={
                    "SMH_GUI_INPUT_CONSENT": "1",
                    "SMH_MOCK_INPUT_FAIL_AFTER_EVENTS": "2",
                },
            ) as (_, expect):
                expect("ONLINE office")
                r_fail = call_input(
                    tok_input2,
                    "key_press",
                    {"target": TARGET_1001, "key": "a", "modifiers": ["ctrl", "shift"]},
                    req_id=40,
                )
                assert r_fail["result"]["isError"] is True, r_fail
                assert "released_holds=2" in r_fail["result"]["content"][0]["text"], r_fail

            # Phase 5: Missing/malformed/conflicting native session controls fail closed (never fail open).
            for env_case, label in [
                (
                    {
                        "SMH_GUI_INPUT_CONSENT": "1",
                        "SMH_GUI_INPUT_ALLOW_NATIVE": "1",
                        "SMH_GUI_INPUT_EXPIRES_AT": "not-a-timestamp",
                    },
                    "malformed_expires_at",
                ),
                (
                    {
                        "SMH_GUI_INPUT_CONSENT": "1",
                        "SMH_GUI_INPUT_ALLOW_NATIVE": "1",
                        "SMH_GUI_INPUT_SESSION_OWNER_FILE": str(owner_file),
                    },
                    "missing_owner_file",
                ),
                (
                    {
                        "SMH_GUI_INPUT_CONSENT": "1",
                        "SMH_GUI_INPUT_ALLOW_NATIVE": "1",
                        "SMH_GUI_INPUT_SESSION_OWNER_FILE": str(owner_file),
                        "SMH_GUI_INPUT_EXPIRES_AT": "9999999999",
                    },
                    "conflicting_owner_and_expires_at",
                ),
            ]:
                with client(
                    root / "keys",
                    port,
                    fp,
                    plugins_dir,
                    extra_args=["--enable-plugin", "windows_gui_input"],
                    extra_env=env_case,
                ) as (_, expect):
                    expect("ONLINE office")
                    r_bad_cfg = call_input(
                        tok_input2,
                        "mouse_move",
                        {"target": TARGET_1001, "x": 5, "y": 5},
                        req_id=41,
                    )
                    assert r_bad_cfg["result"]["isError"] is True, (label, r_bad_cfg)
                    assert (
                        "invalid local operator session configuration"
                        in r_bad_cfg["result"]["content"][0]["text"].lower()
                    ), (label, r_bad_cfg)

            if INCLUDE_PROPOSED:
                # Proposed fix (F8, not yet in baseline 73b5a8c): dual EXPIRES_FILE + EXPIRES_AT fails closed.
                exp_file = root / "expires.txt"
                exp_file.write_text("9999999999", encoding="utf-8")
                with client(
                    root / "keys",
                    port,
                    fp,
                    plugins_dir,
                    extra_args=["--enable-plugin", "windows_gui_input"],
                    extra_env={
                        "SMH_GUI_INPUT_CONSENT": "1",
                        "SMH_GUI_INPUT_ALLOW_NATIVE": "1",
                        "SMH_GUI_INPUT_EXPIRES_FILE": str(exp_file),
                        "SMH_GUI_INPUT_EXPIRES_AT": "9999999999",
                    },
                ) as (_, expect):
                    expect("ONLINE office")
                    r_dual = call_input(
                        tok_input2,
                        "mouse_move",
                        {"target": TARGET_1001, "x": 5, "y": 5},
                        req_id=411,
                    )
                    assert r_dual["result"]["isError"] is True, r_dual

            # Phase 6: Occluding hit target / moved cursor fail closed before pointer click & scroll.
            with client(
                root / "keys",
                port,
                fp,
                plugins_dir,
                extra_args=["--enable-plugin", "windows_gui_input"],
                extra_env={
                    "SMH_GUI_INPUT_CONSENT": "1",
                    "SMH_MOCK_INPUT_OCCLUDED_BY": "9999,8888",
                },
            ) as (_, expect):
                expect("ONLINE office")
                for op_name, op_args in [
                    ("mouse_click", {"target": TARGET_1001, "x": 20, "y": 20}),
                    ("mouse_scroll", {"target": TARGET_1001, "x": 20, "y": 20, "delta_y": -120}),
                ]:
                    r_occ = call_input(tok_input2, op_name, op_args, req_id=42)
                    assert r_occ["result"]["isError"] is True, (op_name, r_occ)
                    assert "occluded" in r_occ["result"]["content"][0]["text"].lower(), (op_name, r_occ)

            with client(
                root / "keys",
                port,
                fp,
                plugins_dir,
                extra_args=["--enable-plugin", "windows_gui_input"],
                extra_env={
                    "SMH_GUI_INPUT_CONSENT": "1",
                    "SMH_MOCK_INPUT_CURSOR_OVERRIDE": "250,250",
                },
            ) as (_, expect):
                expect("ONLINE office")
                r_cur = call_input(
                    tok_input2,
                    "mouse_click",
                    {"target": TARGET_1001, "x": 20, "y": 20},
                    req_id=43,
                )
                assert r_cur["result"]["isError"] is True, r_cur
                assert "actual cursor position" in r_cur["result"]["content"][0]["text"].lower(), r_cur

    assert not root.exists(), f"temporary workspace was not removed: {root}"
    print("windows-gui-input-e2e: ALL PASS")



def run_extra_input_e2e_checks(tok_input2: str, call_input, clip_secret: str) -> dict:
    """Exercise get_clipboard_text roundtrip and mouse_drag mock contracts (desktop scope)."""
    counts: dict[str, int] = {}

    # 1. get_clipboard_text: MockInputBackend is spawned per RPC with an in-memory
    # clipboard, so a fresh spawn returns empty (has_text=False, text=None, utf8_bytes=0)
    # without leaking prior set_clipboard_text contents.
    r_got = call_input(tok_input2, "get_clipboard_text", {}, req_id=341)
    assert r_got["result"]["isError"] is False, r_got
    got = json.loads(r_got["result"]["content"][0]["text"])
    assert got["backend"] == "mock_synthetic" and got["scope"] == "desktop", got
    assert got["has_text"] is False and got["text"] is None and got["utf8_bytes"] == 0, got

    r_set_empty = call_input(tok_input2, "set_clipboard_text", {"text": ""}, req_id=342)
    assert r_set_empty["result"]["isError"] is False, r_set_empty
    set_empty = json.loads(r_set_empty["result"]["content"][0]["text"])
    assert set_empty["utf8_bytes"] == 0 and set_empty["line_count"] == 0, set_empty
    assert "text" not in set_empty, set_empty

    r_got_after = call_input(tok_input2, "get_clipboard_text", {}, req_id=343)
    assert r_got_after["result"]["isError"] is False, r_got_after
    got_after = json.loads(r_got_after["result"]["content"][0]["text"])
    assert got_after["has_text"] is False and got_after["text"] is None, got_after
    counts["get_clipboard_text"] = 3

    # 2. mouse_drag: multi-point negative coordinates + invalid both-forms rejection
    r_drag = call_input(
        tok_input2,
        "mouse_drag",
        {
            "points": [
                {"x": -1500, "y": -100},
                {"x": -1450, "y": -50},
                {"x": -1400, "y": 20},
                {"x": -1350, "y": 80},
            ],
            "button": "left",
            "step_delay_ms": 0,
        },
        req_id=344,
    )
    assert r_drag["result"]["isError"] is False, r_drag
    drag = json.loads(r_drag["result"]["content"][0]["text"])
    assert drag["points_count"] == 4 and drag["events_dispatched"] == 6, drag
    assert drag["start_px"]["x"] == -1500 and drag["end_px"]["x"] == -1350, drag

    r_drag_oob = call_input(
        tok_input2,
        "mouse_drag",
        {
            "target": TARGET_1001,
            "from_x": 10,
            "from_y": 20,
            "to_x": 999,
            "to_y": 60,
        },
        req_id=345,
    )
    assert r_drag_oob["result"]["isError"] is True, r_drag_oob
    assert "outside target window bounds" in r_drag_oob["result"]["content"][0]["text"].lower(), r_drag_oob

    r_drag_two = call_input(
        tok_input2,
        "mouse_drag",
        {
            "target": TARGET_1001,
            "from_x": 10,
            "from_y": 20,
            "to_x": 50,
            "to_y": 60,
            "steps": 4,
        },
        req_id=346,
    )
    assert r_drag_two["result"]["isError"] is False, r_drag_two
    drag_two = json.loads(r_drag_two["result"]["content"][0]["text"])
    assert drag_two["points_count"] == 5, drag_two
    assert drag_two["start_px"]["x"] == 110 and drag_two["end_px"]["x"] == 150, drag_two
    counts["mouse_drag"] = 3
    return counts



def run_uia_input_e2e_checks(tok_input2: str, call_input) -> dict:
    """Exercise all 9 target-directed uia_* pattern ops against MockInputBackend (hwnd 1002, pid 4343)."""
    target_1002 = {"hwnd": 1002, "expected_pid": 4343}
    counts: dict[str, int] = {}

    def _ok(op_name: str, args: dict, req_id: int) -> dict:
        r = call_input(tok_input2, op_name, args, req_id=req_id)
        assert r["result"]["isError"] is False, (op_name, args, r)
        return json.loads(r["result"]["content"][0]["text"])

    def _err(op_name: str, args: dict, req_id: int) -> str:
        r = call_input(tok_input2, op_name, args, req_id=req_id)
        assert r["result"]["isError"] is True, (op_name, args, r)
        return r["result"]["content"][0]["text"]

    # 1. uia_set_value (no raw value echoed + password/readonly fail-closed)
    secret_val = "DraftUia080D_NoEcho"
    sv = _ok("uia_set_value", {"target": target_1002, "selector": {"role": "Edit", "name": "Draft Input"}, "value": secret_val}, 801)
    assert sv["op"] == "uia_set_value" and sv["mutated"] is True, sv
    assert secret_val not in json.dumps(sv), "uia_set_value must not echo raw value"
    _err("uia_set_value", {"target": target_1002, "selector": {"role": "Edit", "name": "Account Password"}, "value": "x"}, 802)
    _err("uia_set_value", {"target": target_1002, "selector": {"role": "Edit", "name": "ReadOnly Field"}, "value": "x"}, 803)
    counts["uia_set_value"] = 3

    # 2. uia_invoke (enabled button + disabled fail-closed)
    inv = _ok("uia_invoke", {"target": target_1002, "selector": {"role": "Button", "name": "Submit"}}, 804)
    assert inv["op"] == "uia_invoke" and inv["invoked"] is True, inv
    _err("uia_invoke", {"target": target_1002, "selector": {"role": "Button", "name": "Disabled Action"}}, 805)
    counts["uia_invoke"] = 2

    # 3. uia_toggle (enabled checkbox + disabled fail-closed)
    tog = _ok("uia_toggle", {"target": target_1002, "selector": {"role": "CheckBox", "name": "Enable Sync"}}, 806)
    assert tog["op"] == "uia_toggle" and tog["mutated"] is True, tog
    _err("uia_toggle", {"target": target_1002, "selector": {"role": "CheckBox", "name": "Disabled Toggle"}}, 807)
    counts["uia_toggle"] = 2

    # 4. uia_select (radio button)
    sel = _ok("uia_select", {"target": target_1002, "selector": {"role": "RadioButton", "name": "Option B"}}, 808)
    assert sel["op"] == "uia_select" and sel["mutated"] is True, sel
    counts["uia_select"] = 1

    # 5. uia_expand_collapse (ComboBox expand + invalid action rejected)
    exp = _ok("uia_expand_collapse", {"target": target_1002, "selector": {"role": "ComboBox", "name": "Theme Selector"}, "action": "expand"}, 809)
    assert exp["op"] == "uia_expand_collapse" and exp["mutated"] is True, exp
    _err("uia_expand_collapse", {"target": target_1002, "selector": {"role": "ComboBox", "name": "Theme Selector"}, "action": "invalid"}, 810)
    counts["uia_expand_collapse"] = 2

    # 6. uia_scroll (Pane scroll + no_amount rejected)
    scr = _ok("uia_scroll", {"target": target_1002, "selector": {"role": "Pane", "name": "Log Viewport"}, "vertical_amount": "small_increment"}, 811)
    assert scr["op"] == "uia_scroll" and scr["mutated"] is True, scr
    _err("uia_scroll", {"target": target_1002, "selector": {"role": "Pane", "name": "Log Viewport"}, "horizontal_amount": "no_amount", "vertical_amount": "no_amount"}, 812)
    counts["uia_scroll"] = 2

    # 7. uia_scroll_into_view (offscreen ListItem)
    siv = _ok("uia_scroll_into_view", {"target": target_1002, "selector": {"role": "ListItem", "name": "Offscreen Row"}}, 813)
    assert siv["op"] == "uia_scroll_into_view" and siv["mutated"] is True, siv
    counts["uia_scroll_into_view"] = 1

    # 8. uia_set_range_value (writable Slider + read-only ProgressBar fail-closed)
    srv = _ok("uia_set_range_value", {"target": target_1002, "selector": {"role": "Slider", "name": "Volume"}, "value": 75.0}, 814)
    assert srv["op"] == "uia_set_range_value" and srv["mutated"] is True, srv
    _err("uia_set_range_value", {"target": target_1002, "selector": {"role": "ProgressBar", "name": "Build Progress"}, "value": 50.0}, 815)
    counts["uia_set_range_value"] = 2

    # 9. uia_realize_item (missing name/automation_id rejected; mock call exercised)
    _err("uia_realize_item", {"target": target_1002, "container_selector": {"role": "Pane", "name": "Log Viewport"}, "selector": {"role": "ListItem"}}, 816)
    ri = call_input(
        tok_input2,
        "uia_realize_item",
        {"target": target_1002, "container_selector": {"role": "Pane", "name": "Log Viewport"}, "selector": {"role": "ListItem", "name": "Offscreen Row"}},
        req_id=817,
    )
    ri_txt = ri["result"]["content"][0]["text"]
    assert ri["result"]["isError"] is False or "itemcontainer" in ri_txt.lower() or "unsupported" in ri_txt.lower() or "not found" in ri_txt.lower(), ri
    counts["uia_realize_item"] = 2

    return counts


if __name__ == "__main__":
    configure_binaries(parse_args(sys.argv[1:]))
    run_checks()
