"""End-to-end test for Windows-first read-only GUI plugin (windows_gui_read)
and bounded MCP image materialization (read_plugin_image).

Draft updated for GUI-068D (baseline 73b5a8c):
- Parameterizes binary paths (--profile / --bin-dir / --*-bin / SMH_BIN_DIR)
  while preserving target/debug defaults and extra server args (e.g. --threaded).
- Keeps all existing verified synthetic mock checks intact.
- Adds optional --include-extended-read-smoke (OFF by default) for read ops
  whose Rust mock source was not present in the GUI-068D snapshot.

Uses SMH_WINDOWS_GUI_MOCK=1 synthetic fixtures ONLY (never captures any real
desktop or window).
"""
import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import socket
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
gui_plugin_exe = repo_root / "target/debug/smh-plugin-windows-gui-read"
if sys.platform == "win32":
    exe = exe.with_suffix(".exe")
    client_exe = client_exe.with_suffix(".exe")
    gui_plugin_exe = gui_plugin_exe.with_suffix(".exe")

SERVER_EXTRA_ARGS: list[str] = []
INCLUDE_EXTENDED_READ_SMOKE = False
INCLUDE_UIA_READ_E2E = False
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
    rel = "plugins/windows-gui-read/plugin.json"
    if not (root / rel).exists():
        raise FileNotFoundError(
            f"missing manifest {root / rel}; pass --repo-root <SMH repo root> or set SMH_REPO_ROOT"
        )
    return root


def resolve_bin_path(base_dir: Path, name: str) -> Path:
    p = base_dir / name
    return p.with_suffix(".exe") if sys.platform == "win32" else p


def configure_binaries(args: argparse.Namespace) -> None:
    global repo_root, exe, client_exe, REQUESTED_DASHBOARD_PORT, gui_plugin_exe, SERVER_EXTRA_ARGS, INCLUDE_EXTENDED_READ_SMOKE, INCLUDE_UIA_READ_E2E, CHECK_ONLY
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
    gui_plugin_exe = (
        Path(args.read_plugin_bin)
        if args.read_plugin_bin
        else resolve_bin_path(base_dir, "smh-plugin-windows-gui-read")
    )
    SERVER_EXTRA_ARGS = list(args.server_arg or [])
    INCLUDE_EXTENDED_READ_SMOKE = bool(args.include_extended_read_smoke)
    INCLUDE_UIA_READ_E2E = bool(args.include_uia_read_e2e)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="SMH windows_gui_read mock E2E test", allow_abbrev=False)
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
        "--include-extended-read-smoke",
        action="store_true",
        help="Also smoke-test newer read ops (requires coordinator validation vs plugins/windows-gui-read source).",
    )
    parser.add_argument(
        "--include-uia-read-e2e",
        action="store_true",
        help="Also run GUI-076D mock E2E checks for all 6 UIA/element windows_gui_read ops (OFF by default).",
    )
    return parser.parse_args(argv)


BAD_IMG_PLUGIN_PY = r'''import hashlib
import json
import os
import struct
import sys
import zlib
from pathlib import Path


def _png_chunk(ctype: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)


def make_deterministic_incompressible_png(width: int = 900, height: int = 850, seed: bytes = b"smh-gui074d-v1") -> bytes:
    stride = 1 + width * 3
    raw = bytearray(stride * height)
    entropy = hashlib.shake_256(seed).digest(width * 3 * height)
    src_off = 0
    dst_off = 0
    row_len = width * 3
    for _ in range(height):
        raw[dst_off] = 0  # filter type None
        raw[dst_off + 1 : dst_off + stride] = entropy[src_off : src_off + row_len]
        src_off += row_len
        dst_off += stride
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    idat = zlib.compress(bytes(raw), level=1)
    return b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", ihdr) + _png_chunk(b"IDAT", idat) + _png_chunk(b"IEND", b"")


req = json.loads(sys.stdin.readline())
op = req.get("op")
args = req.get("args") or {}

if op == "init":
    print(json.dumps({"ok": True, "result": {"initialized": True}}))
elif op == "health":
    print(json.dumps({"ok": True, "result": {"status": "healthy", "detail": "ok"}}))
elif op == "shutdown":
    print(json.dumps({"ok": True, "result": {"shutdown": True}}))
elif op == "make_bad":
    stage_dir = os.environ["SMH_ARTIFACT_STAGING_DIR"]
    mime_type = str(args.get("mime_type", "image/png"))
    payload = bytes(args.get("raw_bytes", [78, 79, 84, 95, 80, 78, 71, 33]))
    (Path(stage_dir) / "bad.bin").write_bytes(payload)
    print(json.dumps({
        "ok": True,
        "result": {
            "smh_artifact_stage": {
                "file": "bad.bin",
                "mime_type": mime_type,
            }
        },
    }))
elif op == "make_oversized_png":
    stage_dir = os.environ["SMH_ARTIFACT_STAGING_DIR"]
    width = int(args.get("width", 900))
    height = int(args.get("height", 850))
    payload = make_deterministic_incompressible_png(width=width, height=height)
    (Path(stage_dir) / "oversized.png").write_bytes(payload)
    print(json.dumps({
        "ok": True,
        "result": {
            "smh_artifact_stage": {
                "file": "oversized.png",
                "mime_type": "image/png",
            }
        },
    }))
else:
    print(json.dumps({"ok": False, "error": f"unknown op: {op}"}))
'''


def setup_plugins_dir(plugins_dir: Path):
    gui_dir = plugins_dir / "windows-gui-read"
    gui_dir.mkdir(parents=True, exist_ok=True)
    manifest_src = json.loads(
        (repo_root / "plugins/windows-gui-read/plugin.json").read_text(encoding="utf-8")
    )
    manifest_src["command"] = [str(gui_plugin_exe)]
    (gui_dir / "plugin.json").write_text(json.dumps(manifest_src), encoding="utf-8")

    bad_dir = plugins_dir / "synth-bad-img"
    bad_dir.mkdir(parents=True, exist_ok=True)
    (bad_dir / "bad_plugin.py").write_text(BAD_IMG_PLUGIN_PY, encoding="utf-8")
    (bad_dir / "plugin.json").write_text(
        json.dumps(
            {
                "id": "synth_bad_img",
                "version": "0.1.0",
                "api_version": 1,
                "min_hub_version": "0.1.0",
                "description": "Synthetic invalid-image fixture plugin",
                "operations": ["make_bad", "make_oversized_png"],
                "command": [sys.executable, "bad_plugin.py"],
            }
        ),
        encoding="utf-8",
    )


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
def client(directory, port, fingerprint, plugins_dir, extra_args=None, ttl_secs=None):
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
    c_env = dict(os.environ, SMH_KEY_DIR=str(directory), SMH_WINDOWS_GUI_MOCK="1")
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


def call_tool(token, name, arguments, req_id=10, expected_status=200):
    return mcp_call(
        token,
        {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        },
        expected_status=expected_status,
    )



def run_uia_read_e2e_checks(tok_a: str, call_tool) -> dict:
    """Exercise all 6 UIA/element windows_gui_read ops against MockGuiBackend contracts."""

    def _call_read(op_name: str, args: dict, req_id: int) -> dict:
        return call_tool(
            tok_a,
            "call_plugin_tool",
            {
                "device": "office",
                "plugin": "windows_gui_read",
                "op": op_name,
                "args": args,
            },
            req_id=req_id,
        )

    def _ok(op_name: str, args: dict, req_id: int) -> dict:
        r = _call_read(op_name, args, req_id)
        assert r["result"]["isError"] is False, (op_name, args, r)
        return json.loads(r["result"]["content"][0]["text"])

    def _err(op_name: str, args: dict, req_id: int, needle: str = "") -> str:
        r = _call_read(op_name, args, req_id)
        assert r["result"]["isError"] is True, (op_name, args, r)
        msg = r["result"]["content"][0]["text"]
        if needle:
            assert needle.lower() in msg.lower(), (op_name, needle, msg)
        return msg

    counts: dict[str, int] = {}

    # 1. inspect_window_text
    ins = _ok("inspect_window_text", {"hwnd": 1001, "expected_pid": 4242}, 701)
    assert ins["window"]["hwnd"] == 1001 and ins["window"]["pid"] == 4242, ins
    assert ins["stats"]["redacted_password_nodes"] == 2, ins
    assert ins["stats"]["returned_nodes"] == 7, ins
    assert ins["stats"]["truncated"] is False, ins
    ins_text = json.dumps(ins)
    assert "Draft message body" in ins_text, ins
    for secret in ("top-secret-password-123", "another-secret-456", "Offscreen scrolled item"):
        assert secret not in ins_text, (secret, ins)

    ins_cmp = _ok("inspect_window_text", {"hwnd": 1001, "expected_pid": 4242, "format": "compact"}, 702)
    assert ins_cmp["format"] == "compact" and ins_cmp["window"]["hwnd"] == 1001, ins_cmp

    ins_tr = _ok("inspect_window_text", {"hwnd": 1001, "max_nodes": 2, "max_text_chars": 10}, 703)
    assert ins_tr["stats"]["returned_nodes"] == 2 and ins_tr["stats"]["truncated"] is True, ins_tr
    assert len(ins_tr["nodes"][0]["name"]) <= 10, ins_tr

    _err("inspect_window_text", {"hwnd": 1001, "expected_pid": 9999}, 704, "pid mismatch")
    _err("inspect_window_text", {"hwnd": 1003}, 705, "minimized")
    _err("inspect_window_text", {"hwnd": 1006}, 706, "hidden")
    _err("inspect_window_text", {"hwnd": 1001, "max_nodes": 501}, 707)
    _err("inspect_window_text", {"hwnd": 1001, "timeout_ms": 50}, 708)
    _err("inspect_window_text", {"hwnd": 1001, "format": "xml"}, 709)
    counts["inspect_window_text"] = 9

    # 2. verify_control_value
    composer_val = "Draft message body"
    composer_sha = hashlib.sha256(composer_val.encode("utf-8")).hexdigest()
    ver = _ok(
        "verify_control_value",
        {
            "target": {"hwnd": 1001, "expected_pid": 4242},
            "selector": {"role": "Edit", "name": "Composer", "automation_id": "composer"},
            "expected_value": composer_val,
        },
        711,
    )
    assert ver["exact_match"] is True and ver["normalized_lf_match"] is True, ver
    assert ver["truncated"] is False and ver["value_source"] == "value_pattern", ver
    assert ver["actual_utf8_bytes"] == len(composer_val.encode("utf-8")), ver
    assert ver["actual_sha256"] == composer_sha, ver
    assert "actual_value" not in ver and "expected_value" not in ver, ver
    assert composer_val not in json.dumps(ver), ver

    ver_sha = _ok(
        "verify_control_value",
        {
            "hwnd": 1001,
            "expected_pid": 4242,
            "selector": {"role": "Edit", "automation_id": "composer"},
            "expected_sha256": composer_sha.upper(),
        },
        712,
    )
    assert ver_sha["exact_match"] is True and ver_sha["normalized_lf_match"] is None, ver_sha

    ver_wrong = _ok(
        "verify_control_value",
        {
            "hwnd": 1001,
            "expected_pid": 4242,
            "selector": {"role": "Edit", "name": "Composer"},
            "expected_value": "Different draft",
        },
        713,
    )
    assert ver_wrong["exact_match"] is False and ver_wrong["normalized_lf_match"] is False, ver_wrong
    assert ver_wrong["truncated"] is False, ver_wrong

    ver_big = _ok(
        "verify_control_value",
        {
            "hwnd": 1001,
            "expected_pid": 4242,
            "selector": {"role": "Edit", "name": "OversizedComposer"},
            "expected_value": "A" * 32768,
        },
        714,
    )
    assert ver_big["truncated"] is True and ver_big["exact_match"] is False, ver_big

    _err(
        "verify_control_value",
        {"hwnd": 1001, "expected_pid": 9999, "selector": {"role": "Edit", "name": "Composer"}, "expected_value": composer_val},
        715,
        "pid mismatch",
    )
    _err("verify_control_value", {"hwnd": 1001, "expected_pid": 4242, "selector": {"role": "Edit", "name": "Secret Token"}, "expected_value": "x"}, 716)
    _err("verify_control_value", {"hwnd": 1001, "expected_pid": 4242, "selector": {"role": "Edit"}, "expected_value": "x"}, 717)
    counts["verify_control_value"] = 7

    # 3. inspect_control_state
    st_chk = _ok(
        "inspect_control_state",
        {"target": {"hwnd": 1001, "expected_pid": 4242}, "selector": {"role": "CheckBox", "name": "Enable Sync"}},
        721,
    )
    assert st_chk["patterns"]["toggle"]["supported"] is True, st_chk
    assert st_chk["patterns"]["toggle"]["state"] == "indeterminate", st_chk
    assert st_chk["patterns"]["selection_item"]["supported"] is False, st_chk

    st_rad = _ok(
        "inspect_control_state",
        {"target": {"hwnd": 1001, "expected_pid": 4242}, "selector": {"role": "RadioButton", "name": "Option B"}},
        722,
    )
    assert st_rad["patterns"]["selection_item"]["supported"] is True, st_rad
    assert st_rad["patterns"]["selection_item"]["is_selected"] is True, st_rad
    assert st_rad["patterns"]["toggle"]["supported"] is False, st_rad

    st_edit = _ok(
        "inspect_control_state",
        {"target": {"hwnd": 1001, "expected_pid": 4242}, "selector": {"role": "Edit", "name": "Ask ChatGPT"}},
        723,
    )
    assert st_edit["patterns"]["toggle"]["supported"] is False, st_edit
    assert st_edit["patterns"]["selection_item"]["supported"] is False, st_edit

    _err("inspect_control_state", {"hwnd": 1001, "expected_pid": 4242, "selector": {"role": "RadioButton"}}, 724)
    _err("inspect_control_state", {"hwnd": 1001, "expected_pid": 4242, "selector": {"role": "CheckBox", "name": "Hidden Option"}}, 725)
    _err("inspect_control_state", {"hwnd": 1001, "expected_pid": 4242, "selector": {"role": "Edit", "name": "Secret Password"}}, 726)
    _err("inspect_control_state", {"hwnd": 1001, "expected_pid": 9999, "selector": {"role": "CheckBox", "name": "Enable Sync"}}, 727, "pid mismatch")
    counts["inspect_control_state"] = 7

    # 4. find_element
    fe = _ok(
        "find_element",
        {
            "hwnd": 1001,
            "expected_pid": 4242,
            "selector": {"role": "Button", "name": "Send"},
            "use_cache": True,
            "include_ref": True,
        },
        731,
    )
    assert fe["status"] == "unique" and fe["found"] is True, fe
    assert fe["element"]["ref"] == "e1", fe
    assert fe["element"]["automation_id"] == "send_btn", fe
    snap_id = fe["snapshot_id"]
    assert isinstance(snap_id, str) and snap_id.startswith("snap_"), fe

    fe_amb = _ok(
        "find_element",
        {"hwnd": 1001, "expected_pid": 4242, "selector": {"role": "RadioButton"}, "max_candidates": 2},
        732,
    )
    assert fe_amb["status"] == "ambiguous" and fe_amb["found"] is False, fe_amb
    assert fe_amb["match_count"] == 2 and len(fe_amb["candidates"]) == 2, fe_amb

    fe_nf = _ok(
        "find_element",
        {"hwnd": 1001, "expected_pid": 4242, "selector": {"role": "Button", "name": "Missing"}},
        733,
    )
    assert fe_nf["status"] == "not_found" and fe_nf["found"] is False, fe_nf
    _err("find_element", {"hwnd": 1001, "expected_pid": 4242, "selector": {}}, 734)
    _err("find_element", {"hwnd": 1001, "expected_pid": 9999, "selector": {"role": "Button", "name": "Send"}}, 735, "pid mismatch")
    counts["find_element"] = 5

    # 5. capture_element (ref roundtrip via CheckBox "Enable Sync", present in both
    # inspect_window_text and inspect_control_state mock fixtures, + fail-closed)
    fe_cap = _ok(
        "find_element",
        {
            "hwnd": 1001,
            "expected_pid": 4242,
            "selector": {"role": "CheckBox", "name": "Enable Sync"},
            "use_cache": True,
            "include_ref": True,
        },
        740,
    )
    assert fe_cap["status"] == "unique" and fe_cap["found"] is True, fe_cap
    assert fe_cap["element"]["ref"] == "e1", fe_cap
    assert fe_cap["element"]["automation_id"] == "sync_chk", fe_cap
    cap_snap_id = fe_cap["snapshot_id"]
    assert isinstance(cap_snap_id, str) and cap_snap_id.startswith("snap_"), fe_cap

    cap = _ok(
        "capture_element",
        {
            "hwnd": 1001,
            "expected_pid": 4242,
            "element_ref": {"snapshot_id": cap_snap_id, "ref": "e1"},
            "padding_px": 10,
            "format": "png",
        },
        741,
    )
    assert cap["capture_mode"] == "window_only_element_crop", cap
    assert cap["dpi"] == 96, cap
    assert cap["resolved_ref"]["ref"] == "e1", cap
    assert cap["encoded_width_px"] == 200 and cap["encoded_height_px"] == 48, cap
    cap_art = cap["artifact"]
    assert cap_art["mime_type"] == "image/png" and cap_art["total_bytes"] > 0, cap_art
    cap_img = call_tool(
        tok_a,
        "read_plugin_image",
        {"device": "office", "plugin": "windows_gui_read", "artifact_id": cap_art["artifact_id"]},
        req_id=742,
    )
    assert cap_img["result"]["isError"] is False, cap_img
    cap_block = [c for c in cap_img["result"]["content"] if c.get("type") == "image"][0]
    cap_raw = base64.b64decode(cap_block["data"], validate=True)
    assert cap_raw.startswith(b"\x89PNG\r\n\x1a\n"), "capture_element missing PNG magic"
    assert hashlib.sha256(cap_raw).hexdigest() == cap_art["sha256"], "capture_element sha256 mismatch"

    _err("capture_element", {"hwnd": 1001, "expected_pid": 4242, "element_ref": {"snapshot_id": "snap_9999999999_1_1", "ref": "e1"}}, 743)
    _err("capture_element", {"hwnd": 1001, "expected_pid": 4242, "selector": {"role": "Edit", "name": "Secret Token"}}, 744)
    _err("capture_element", {"hwnd": 1001, "expected_pid": 9999, "selector": {"role": "Button", "name": "Send"}}, 745, "pid mismatch")
    counts["capture_element"] = 4

    # 6. wait_for_ui_state
    for rid, extra in [
        (751, {"predicate": "control_present", "selector": {"role": "Button", "name": "Send"}}),
        (752, {"predicate": "control_enabled", "selector": {"role": "CheckBox", "name": "Enable Sync"}}),
        (753, {"predicate": "control_absent", "selector": {"role": "Button", "name": "Missing"}}),
        (754, {"predicate": "toggle_state", "selector": {"role": "CheckBox", "name": "Enable Sync"}, "expected_state": "indeterminate"}),
        (755, {"predicate": "is_selected", "selector": {"role": "RadioButton", "name": "Option B"}, "expected_bool": True}),
    ]:
        wr = _ok(
            "wait_for_ui_state",
            {
                "hwnd": 1001,
                "expected_pid": 4242,
                "timeout_ms": 500,
                "interval_ms": 50,
                "max_attempts": 2,
                **extra,
            },
            rid,
        )
        assert wr["status"] == "matched" and wr["matched"] is True, (extra, wr)

    wr_to = _ok(
        "wait_for_ui_state",
        {
            "hwnd": 1001,
            "expected_pid": 4242,
            "predicate": "control_present",
            "selector": {"role": "Button", "name": "Missing"},
            "timeout_ms": 200,
            "interval_ms": 50,
            "max_attempts": 2,
        },
        756,
    )
    assert wr_to["status"] != "matched" and wr_to["matched"] is False, wr_to
    wr_pid = _ok(
        "wait_for_ui_state",
        {"hwnd": 1001, "expected_pid": 9999, "predicate": "control_present", "selector": {"role": "Button", "name": "Send"}, "timeout_ms": 200, "interval_ms": 50, "max_attempts": 2},
        757,
    )
    assert wr_pid["status"] == "target_invalid" and wr_pid["matched"] is False, wr_pid
    assert "pid changed" in wr_pid["reason"].lower(), wr_pid
    counts["wait_for_ui_state"] = 7
    return counts


def run_main_checks():
    for label, path in [
        ("smh-server", exe),
        ("smh-client", client_exe),
        ("smh-plugin-windows-gui-read", gui_plugin_exe),
    ]:
        assert path.exists(), f"missing {label} binary at {path}"

    if CHECK_ONLY:
        print(f"check-only OK: repo_root={repo_root} dashboard={DASHBOARD_HOST} exe={exe}")
        return

    with TemporaryDirectory(prefix="smh-gui-read-e2e-") as tmp:
        root = Path(tmp)
        plugins_dir = root / "plugins"
        setup_plugins_dir(plugins_dir)

        with hub(root) as (_, port, fp):
            for _ in range(50):
                try:
                    admin_post("/login", {"user": "admin", "password": password})
                    break
                except OSError:
                    sleep(0.05)

            tok_wild = issue_token("legacy_wildcard", devices="*", plugins="*")
            tok_wild_dev = issue_token(
                "gui_wildcard_device",
                devices="*",
                plugins="windows_gui_read,sysinfo",
            )
            tok_a = issue_token(
                "gui_agent_a",
                devices="office",
                plugins="windows_gui_read,synth_bad_img",
            )
            tok_b = issue_token(
                "gui_agent_b",
                devices="office",
                plugins="windows_gui_read",
            )

            tools_resp = mcp_call(
                tok_a, {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
            )
            tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
            assert "read_plugin_image" in tool_names, tool_names

            # Phase 1: Default-deny (no --enable-plugin windows_gui_read).
            with client(root / "keys", port, fp, plugins_dir) as (_, expect):
                code = expect("PAIR ").split()[1]
                admin_post("/approve", {"code": code})
                expect("ONLINE office")

                lp = call_tool(tok_a, "list_plugins", {"device": "office"}, req_id=2)
                assert lp["result"]["isError"] is False, lp
                lp_data = json.loads(lp["result"]["content"][0]["text"])
                plugins_list = lp_data["plugins"] if isinstance(lp_data, dict) else lp_data
                gui_entry = [p for p in plugins_list if p["name"] == "windows_gui_read"]
                assert len(gui_entry) == 1, lp_data
                assert gui_entry[0]["enabled"] is False, gui_entry[0]

                r_wild = call_tool(
                    tok_wild,
                    "call_plugin_tool",
                    {"device": "office", "plugin": "windows_gui_read", "op": "list_displays"},
                    req_id=3,
                )
                assert r_wild["result"]["isError"] is True, r_wild
                assert "not allowed" in r_wild["result"]["content"][0]["text"].lower(), r_wild

                r_hub_deny = call_tool(
                    tok_a,
                    "call_plugin_tool",
                    {"device": "office", "plugin": "windows_gui_read", "op": "list_displays"},
                    req_id=4,
                )
                assert r_hub_deny["result"]["isError"] is True, r_hub_deny
                assert "disabled by hub policy" in r_hub_deny["result"]["content"][0]["text"].lower()

                admin_post(
                    "/plugins/toggle",
                    {"device": "office", "plugin": "windows_gui_read", "enabled": "1"},
                )
                sleep(0.2)
                r_local_deny = call_tool(
                    tok_a,
                    "call_plugin_tool",
                    {"device": "office", "plugin": "windows_gui_read", "op": "list_displays"},
                    req_id=5,
                )
                assert r_local_deny["result"]["isError"] is True, r_local_deny
                assert "disabled" in r_local_deny["result"]["content"][0]["text"].lower()

            # Phase 2: Explicit opt-in (--enable-plugin windows_gui_read, mock backend).
            with client(
                root / "keys",
                port,
                fp,
                plugins_dir,
                extra_args=["--enable-plugin", "windows_gui_read"],
            ) as (_, expect):
                expect("ONLINE office")

                r_wild2 = call_tool(
                    tok_wild,
                    "call_plugin_tool",
                    {"device": "office", "plugin": "windows_gui_read", "op": "list_displays"},
                    req_id=10,
                )
                assert r_wild2["result"]["isError"] is True, r_wild2

                r_wild_dev_gui = call_tool(
                    tok_wild_dev,
                    "call_plugin_tool",
                    {"device": "office", "plugin": "windows_gui_read", "op": "list_displays"},
                    req_id=101,
                )
                assert r_wild_dev_gui["result"]["isError"] is True, r_wild_dev_gui
                assert "not allowed to access device" in r_wild_dev_gui["result"]["content"][0]["text"].lower()

                r_wild_dev_sys = call_tool(
                    tok_wild_dev,
                    "device_info",
                    {"device": "office"},
                    req_id=102,
                )
                assert r_wild_dev_sys["result"]["isError"] is False, r_wild_dev_sys

                ld = call_tool(
                    tok_a,
                    "call_plugin_tool",
                    {"device": "office", "plugin": "windows_gui_read", "op": "list_displays"},
                    req_id=11,
                )
                assert ld["result"]["isError"] is False, ld
                ld_data = json.loads(ld["result"]["content"][0]["text"])
                assert ld_data["backend"] == "mock_synthetic", ld_data
                assert ld_data["coordinate_space"] == "physical_pixels"
                assert len(ld_data["displays"]) == 2
                d1, d2 = ld_data["displays"]
                assert d1["id"] == "DISPLAY1" and d1["is_primary"] is True
                assert d1["dpi_x"] == 96 and d1["scale_factor"] == 1.0
                assert d2["id"] == "DISPLAY2" and d2["dpi_x"] == 144 and d2["scale_factor"] == 1.5
                assert d2["bounds_px"]["x"] == 1920 and d2["bounds_px"]["width"] == 2560

                lw = call_tool(
                    tok_a,
                    "call_plugin_tool",
                    {
                        "device": "office",
                        "plugin": "windows_gui_read",
                        "op": "list_windows",
                        "args": {"include_minimized": True},
                    },
                    req_id=12,
                )
                assert lw["result"]["isError"] is False, lw
                lw_data = json.loads(lw["result"]["content"][0]["text"])
                assert len(lw_data["windows"]) >= 4
                assert any(w["hwnd"] == 1003 and w["is_minimized"] is True for w in lw_data["windows"])

                if INCLUDE_EXTENDED_READ_SMOKE:
                    # Requires coordinator validation against plugins/windows-gui-read/src/main.rs
                    # (not included in the GUI-068D read-only snapshot).
                    for op_name, op_args in [
                        ("list_capture_backends", {}),
                        ("list_ocr_languages", {}),
                    ]:
                        r_ext = call_tool(
                            tok_a,
                            "call_plugin_tool",
                            {
                                "device": "office",
                                "plugin": "windows_gui_read",
                                "op": op_name,
                                "args": op_args,
                            },
                            req_id=121,
                        )
                        assert r_ext["result"]["isError"] is False, (op_name, r_ext)

                    r_ocr_desk = call_tool(
                        tok_a,
                        "call_plugin_tool",
                        {
                            "device": "office",
                            "plugin": "windows_gui_read",
                            "op": "ocr_read",
                            "args": {"target_type": "desktop"},
                        },
                        req_id=122,
                    )
                    assert r_ocr_desk["result"]["isError"] is True, r_ocr_desk

                if INCLUDE_UIA_READ_E2E:
                    run_uia_read_e2e_checks(tok_a, call_tool)

                cap_png = call_tool(
                    tok_a,
                    "call_plugin_tool",
                    {
                        "device": "office",
                        "plugin": "windows_gui_read",
                        "op": "capture_screen",
                        "args": {
                            "target_type": "display",
                            "display_id": "DISPLAY1",
                            "format": "png",
                            "max_width": 320,
                        },
                    },
                    req_id=13,
                )
                assert cap_png["result"]["isError"] is False, cap_png
                cap_png_data = json.loads(cap_png["result"]["content"][0]["text"])
                art_png = cap_png_data["artifact"]
                assert art_png["mime_type"] == "image/png"
                assert cap_png_data["capture_width_px"] == 320

                img_png = call_tool(
                    tok_a,
                    "read_plugin_image",
                    {
                        "device": "office",
                        "plugin": "windows_gui_read",
                        "artifact_id": art_png["artifact_id"],
                    },
                    req_id=14,
                )
                assert img_png["result"]["isError"] is False, img_png
                content = img_png["result"]["content"]
                img_blocks = [c for c in content if c.get("type") == "image"]
                assert len(img_blocks) == 1, content
                assert img_blocks[0]["mimeType"] == "image/png"
                raw_png = base64.b64decode(img_blocks[0]["data"], validate=True)
                assert raw_png.startswith(b"\x89PNG\r\n\x1a\n")
                assert len(raw_png) == art_png["total_bytes"]
                assert hashlib.sha256(raw_png).hexdigest() == art_png["sha256"]

                cap_jpg = call_tool(
                    tok_a,
                    "call_plugin_tool",
                    {
                        "device": "office",
                        "plugin": "windows_gui_read",
                        "op": "capture_screen",
                        "args": {
                            "target_type": "window",
                            "hwnd": 1002,
                            "format": "jpeg",
                            "quality": 85,
                        },
                    },
                    req_id=15,
                )
                assert cap_jpg["result"]["isError"] is False, cap_jpg
                cap_jpg_data = json.loads(cap_jpg["result"]["content"][0]["text"])
                art_jpg = cap_jpg_data["artifact"]
                assert art_jpg["mime_type"] == "image/jpeg"

                img_jpg = call_tool(
                    tok_a,
                    "read_plugin_image",
                    {
                        "device": "office",
                        "plugin": "windows_gui_read",
                        "artifact_id": art_jpg["artifact_id"],
                    },
                    req_id=16,
                )
                assert img_jpg["result"]["isError"] is False, img_jpg
                jpg_block = [c for c in img_jpg["result"]["content"] if c.get("type") == "image"][0]
                assert jpg_block["mimeType"] == "image/jpeg"
                raw_jpg = base64.b64decode(jpg_block["data"], validate=True)
                assert raw_jpg[:3] == b"\xff\xd8\xff" and raw_jpg[-2:] == b"\xff\xd9"
                assert hashlib.sha256(raw_jpg).hexdigest() == art_jpg["sha256"]

                for bad_args, expected in [
                    ({"target_type": "display", "display_id": "DISPLAY99"}, "unknown display_id"),
                    ({"target_type": "window", "hwnd": 1003}, "minimized"),
                    ({"target_type": "window", "hwnd": 1005}, "fallback is disabled"),
                    ({"target_type": "window", "hwnd": 1006}, "hidden"),
                    ({"target_type": "window", "hwnd": 1007}, "exceed maximum allowed"),
                    ({"target_type": "display", "display_id": "DISPLAY1", "format": "bmp"}, "unsupported format"),
                    ({}, "target_type"),
                ]:
                    r_bad = call_tool(
                        tok_a,
                        "call_plugin_tool",
                        {"device": "office", "plugin": "windows_gui_read", "op": "capture_screen", "args": bad_args},
                        req_id=20,
                    )
                    assert r_bad["result"]["isError"] is True, r_bad
                    assert expected in r_bad["result"]["content"][0]["text"].lower(), r_bad

                r_mut = call_tool(
                    tok_a,
                    "call_plugin_tool",
                    {"device": "office", "plugin": "windows_gui_read", "op": "mouse_click", "args": {"x": 1, "y": 1}},
                    req_id=21,
                )
                assert r_mut["result"]["isError"] is True, r_mut

                # Valid compressed HWND 1004 capture succeeds within the 2 MiB image cap.
                cap_1004 = call_tool(
                    tok_a,
                    "call_plugin_tool",
                    {
                        "device": "office",
                        "plugin": "windows_gui_read",
                        "op": "capture_screen",
                        "args": {
                            "target_type": "window",
                            "hwnd": 1004,
                            "format": "png",
                            "max_bytes": 8 * 1024 * 1024,
                        },
                    },
                    req_id=22,
                )
                assert cap_1004["result"]["isError"] is False, cap_1004
                art_1004 = json.loads(cap_1004["result"]["content"][0]["text"])["artifact"]
                assert 0 < art_1004["total_bytes"] <= 2 * 1024 * 1024, art_1004
                assert art_1004["mime_type"] == "image/png", art_1004

                chunk_1004 = call_tool(
                    tok_a,
                    "read_plugin_artifact",
                    {"device": "office", "plugin": "windows_gui_read", "artifact_id": art_1004["artifact_id"], "offset": 0, "max_bytes": 32768},
                    req_id=23,
                )
                assert chunk_1004["result"]["isError"] is False, chunk_1004

                img_1004 = call_tool(
                    tok_a,
                    "read_plugin_image",
                    {"device": "office", "plugin": "windows_gui_read", "artifact_id": art_1004["artifact_id"]},
                    req_id=231,
                )
                assert img_1004["result"]["isError"] is False, img_1004
                block_1004 = [c for c in img_1004["result"]["content"] if c.get("type") == "image"][0]
                raw_1004 = base64.b64decode(block_1004["data"], validate=True)
                assert raw_1004.startswith(b"\x89PNG\r\n\x1a\n")
                assert len(raw_1004) == art_1004["total_bytes"]
                assert hashlib.sha256(raw_1004).hexdigest() == art_1004["sha256"]

                # Separate deterministic incompressible valid >2 MiB PNG verifies real size cap rejection.
                cap_big = call_tool(
                    tok_a,
                    "call_plugin_tool",
                    {
                        "device": "office",
                        "plugin": "synth_bad_img",
                        "op": "make_oversized_png",
                        "args": {"width": 900, "height": 850},
                    },
                    req_id=24,
                )
                assert cap_big["result"]["isError"] is False, cap_big
                art_big = json.loads(cap_big["result"]["content"][0]["text"])["artifact"]
                assert art_big["mime_type"] == "image/png", art_big
                assert art_big["total_bytes"] > 2 * 1024 * 1024, art_big

                chunk0 = call_tool(
                    tok_a,
                    "read_plugin_artifact",
                    {"device": "office", "plugin": "synth_bad_img", "artifact_id": art_big["artifact_id"], "offset": 0, "max_bytes": 32768},
                    req_id=241,
                )
                assert chunk0["result"]["isError"] is False, chunk0
                chunk0_data = json.loads(chunk0["result"]["content"][0]["text"])
                chunk0_raw = base64.b64decode(chunk0_data["data_base64"], validate=True)
                assert chunk0_raw.startswith(b"\x89PNG\r\n\x1a\n"), "oversized fixture missing PNG magic"

                img_big = call_tool(
                    tok_a,
                    "read_plugin_image",
                    {"device": "office", "plugin": "synth_bad_img", "artifact_id": art_big["artifact_id"]},
                    req_id=242,
                )
                assert img_big["result"]["isError"] is True, img_big
                assert "limit" in img_big["result"]["content"][0]["text"].lower()

                for mime_t, raw_b, needle in [
                    ("application/octet-stream", [1, 2, 3, 4], "not an allowed image"),
                    ("image/png", [78, 79, 84, 95, 80, 78, 71, 33], "magic bytes"),
                ]:
                    st = call_tool(
                        tok_a,
                        "call_plugin_tool",
                        {"device": "office", "plugin": "synth_bad_img", "op": "make_bad", "args": {"mime_type": mime_t, "raw_bytes": raw_b}},
                        req_id=25,
                    )
                    assert st["result"]["isError"] is False, st
                    bad_art = json.loads(st["result"]["content"][0]["text"])["artifact"]["artifact_id"]
                    ri = call_tool(
                        tok_a,
                        "read_plugin_image",
                        {"device": "office", "plugin": "synth_bad_img", "artifact_id": bad_art},
                        req_id=26,
                    )
                    assert ri["result"]["isError"] is True, ri
                    assert needle in ri["result"]["content"][0]["text"].lower(), ri

                for tok_denied in (tok_b, tok_wild_dev):
                    for tool_name, extra in [("read_plugin_image", {}), ("read_plugin_artifact", {"offset": 0})]:
                        r_cross = call_tool(
                            tok_denied,
                            tool_name,
                            {"device": "office", "plugin": "windows_gui_read", "artifact_id": art_png["artifact_id"], **extra},
                            req_id=27,
                        )
                        assert r_cross["result"]["isError"] is True, r_cross

                admin_post("/tokens/revoke", {"name": "gui_agent_a"})
                call_tool(
                    tok_a,
                    "read_plugin_image",
                    {"device": "office", "plugin": "windows_gui_read", "artifact_id": art_png["artifact_id"]},
                    req_id=28,
                    expected_status=401,
                )

                tok_a_recreated = issue_token(
                    "gui_agent_a",
                    devices="office",
                    plugins="windows_gui_read",
                )
                for tool_name, extra in [("read_plugin_image", {}), ("read_plugin_artifact", {"offset": 0})]:
                    r_re = call_tool(
                        tok_a_recreated,
                        tool_name,
                        {"device": "office", "plugin": "windows_gui_read", "artifact_id": art_png["artifact_id"], **extra},
                        req_id=29,
                    )
                    assert r_re["result"]["isError"] is True, r_re

                cap_fresh = call_tool(
                    tok_a_recreated,
                    "call_plugin_tool",
                    {
                        "device": "office",
                        "plugin": "windows_gui_read",
                        "op": "capture_screen",
                        "args": {"target_type": "display", "display_id": "DISPLAY1", "format": "png", "max_width": 160},
                    },
                    req_id=30,
                )
                assert cap_fresh["result"]["isError"] is False, cap_fresh
                art_fresh = json.loads(cap_fresh["result"]["content"][0]["text"])["artifact"]["artifact_id"]
                admin_post("/plugins/toggle", {"device": "office", "plugin": "windows_gui_read", "enabled": "0"})
                r_dis = call_tool(
                    tok_a_recreated,
                    "read_plugin_image",
                    {"device": "office", "plugin": "windows_gui_read", "artifact_id": art_fresh},
                    req_id=31,
                )
                assert r_dis["result"]["isError"] is True, r_dis
                admin_post("/plugins/toggle", {"device": "office", "plugin": "windows_gui_read", "enabled": "1"})

            # Phase 3: Active TTL expiry pruning (SMH_ARTIFACT_TTL_SECS=1).
            with client(
                root / "keys",
                port,
                fp,
                plugins_dir,
                extra_args=["--enable-plugin", "windows_gui_read"],
                ttl_secs=1,
            ) as (_, expect):
                expect("ONLINE office")
                cap_ttl = call_tool(
                    tok_a_recreated,
                    "call_plugin_tool",
                    {
                        "device": "office",
                        "plugin": "windows_gui_read",
                        "op": "capture_screen",
                        "args": {"target_type": "display", "display_id": "DISPLAY1", "format": "png", "max_width": 160},
                    },
                    req_id=40,
                )
                assert cap_ttl["result"]["isError"] is False, cap_ttl
                art_ttl = json.loads(cap_ttl["result"]["content"][0]["text"])["artifact"]["artifact_id"]
                sleep(2.2)
                r_exp = call_tool(
                    tok_a_recreated,
                    "read_plugin_image",
                    {"device": "office", "plugin": "windows_gui_read", "artifact_id": art_ttl},
                    req_id=41,
                )
                assert r_exp["result"]["isError"] is True, r_exp

    assert not root.exists(), f"temporary workspace was not removed: {root}"
    print("windows-gui-read-e2e: ALL PASS")


if __name__ == "__main__":
    configure_binaries(parse_args(sys.argv[1:]))
    run_main_checks()
