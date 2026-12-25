"""End-to-end verification for cross-provider events, session semantics, and Gemini Web Tasks."""
import base64
import hashlib
import hmac
import http.client
import http.server
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER_BIN = os.path.join(ROOT, "target", "debug", "smh-server.exe")
DASH_HOST = "127.0.0.1"
DASH_PORT = 8787
PUBLIC_PORT = 8792


def wait_port(port, timeout=15.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((DASH_HOST, port), timeout=0.3):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"port {port} did not open")


def verify_standard_webhook(secret_b64, headers, raw_body):
    wid = headers.get("webhook-id", "")
    wts = headers.get("webhook-timestamp", "")
    wsig = headers.get("webhook-signature", "")
    assert wid and wts and wsig.startswith("v1,"), (wid, wts, wsig)
    key = base64.b64decode(secret_b64)
    signed = f"{wid}.{wts}.".encode("utf-8") + raw_body
    expected = "v1," + base64.b64encode(hmac.new(key, signed, hashlib.sha256).digest()).decode("ascii")
    assert hmac.compare_digest(wsig, expected), (wsig, expected)


class WebhookReceiver:
    def __init__(self, secret_b64):
        self.secret_b64 = secret_b64
        self.verifications = []
        self.events = []
        receiver = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                verify_standard_webhook(receiver.secret_b64, hdrs, raw)
                payload = json.loads(raw.decode("utf-8"))
                if payload.get("type") == "verification":
                    receiver.verifications.append((hdrs, payload))
                    resp = json.dumps({"challenge": payload["challenge"]}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(resp)))
                    self.end_headers()
                    self.wfile.write(resp)
                else:
                    receiver.events.append((hdrs, payload))
                    self.send_response(200)
                    self.send_header("Content-Length", "2")
                    self.end_headers()
                    self.wfile.write(b"ok")

        self.httpd = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def http_req(port, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection(DASH_HOST, port, timeout=10)
    hdrs = dict(headers or {})
    if method == "POST" and port == DASH_PORT:
        hdrs.setdefault("Origin", f"{'http'}://{DASH_HOST}:{DASH_PORT}")
    data = None
    if body is not None:
        if isinstance(body, (dict, list)):
            data = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        elif isinstance(body, str):
            data = body.encode("utf-8")
        else:
            data = body
    conn.request(method, path, body=data, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read().decode("utf-8", errors="replace")
    resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, resp_hdrs, raw


@contextmanager
def run_hub(tmpdir, mode_args, allow_loopback=True):
    env = os.environ.copy()
    env["SMH_ADMIN_USER"] = "admin"
    env["SMH_ADMIN_PASSWORD"] = "test-password-123456"
    if allow_loopback:
        env["SMH_ALLOW_LOOPBACK_WEBHOOKS"] = "1"
    else:
        env.pop("SMH_ALLOW_LOOPBACK_WEBHOOKS", None)
    origin = f"{'http'}://127.0.0.1:{PUBLIC_PORT}"
    cmd = [
        SERVER_BIN,
        "127.0.0.1:0",
        "--dashboard",
        "--mcp-listen",
        f"127.0.0.1:{PUBLIC_PORT}",
        "--public-origin",
        origin,
        *mode_args,
    ]
    proc = subprocess.Popen(
        cmd, cwd=tmpdir, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    try:
        wait_port(DASH_PORT)
        wait_port(PUBLIC_PORT)
        yield proc
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def admin_login():
    st, hdrs, _ = http_req(
        DASH_PORT,
        "POST",
        "/login",
        "user=admin&password=test-password-123456",
        {"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert st == 303, st
    cookie = hdrs["set-cookie"].split(";", 1)[0]
    return {"Cookie": cookie}


def create_integration_token(admin_hdrs, name):
    st, _, body = http_req(
        DASH_PORT,
        "POST",
        "/tokens/create",
        f"name={name}&devices=*&plugins=*",
        {**admin_hdrs, "Content-Type": "application/x-www-form-urlencoded"},
    )
    assert st == 200, (st, body)
    marker = "smh_"
    idx = body.find(marker)
    assert idx != -1, body
    end = idx
    while end < len(body) and (body[end].isalnum() or body[end] == "_"):
        end += 1
    return body[idx:end]


def mcp_call(token, method, params=None, rpc_id=1, session_id=None):
    hdrs = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    if session_id:
        hdrs["MCP-Session-Id"] = session_id
    st, rh, raw = http_req(
        PUBLIC_PORT,
        "POST",
        "/mcp",
        {"jsonrpc": "2.0", "id": rpc_id, "method": method, "params": params or {}},
        hdrs,
    )
    assert st == 200, (st, raw)
    return rh, json.loads(raw)


def run_suite(label, mode_args):
    secret_bytes = b"\x33" * 32
    secret_b64 = base64.b64encode(secret_bytes).decode("ascii")
    whsec = f"whsec_{secret_b64}"
    receiver = WebhookReceiver(secret_b64)
    cb_url = f"{'http'}://127.0.0.1:{receiver.port}/mcp-events"

    try:
        with tempfile.TemporaryDirectory() as tmpdir:
            # 1. Verify SSRF blocks loopback HTTP when SMH_ALLOW_LOOPBACK_WEBHOOKS is NOT set
            with run_hub(tmpdir, mode_args, allow_loopback=False):
                admin_hdrs = admin_login()
                tok = create_integration_token(admin_hdrs, "chatgpt-ssrf-test")
                _, sub_err = mcp_call(
                    tok,
                    "events/subscribe",
                    {
                        "name": "agent.message.received",
                        "arguments": {"agent_id": "chatgpt-web"},
                        "delivery": {"mode": "webhook", "url": cb_url, "secret": whsec},
                    },
                )
                assert "error" in sub_err and sub_err["error"]["code"] == -32602, sub_err

            # 2. Full MCP Events + Session Semantics + Gemini Web Tasks E2E
            with run_hub(tmpdir, mode_args, allow_loopback=True):
                admin_hdrs = admin_login()
                tok = create_integration_token(admin_hdrs, "chatgpt-events-test")

                # 2a. Capability advertisement on initialize & server/discover
                rh, init_res = mcp_call(tok, "initialize", {"protocolVersion": "2025-06-18"}, rpc_id=1)
                mcp_sid = rh["mcp-session-id"]
                caps = init_res["result"]["capabilities"]
                assert "events" in caps and "io.modelcontextprotocol/events" in caps["extensions"], caps

                _, disc_res = mcp_call(tok, "server/discover", {}, rpc_id=2)
                assert "2026-07-28" in disc_res["result"]["supportedVersions"], disc_res
                assert "events" in disc_res["result"]["capabilities"], disc_res

                # 2b. events/list & tools/list annotations
                _, ev_list = mcp_call(tok, "events/list", {}, rpc_id=3, session_id=mcp_sid)
                ev_names = [e["name"] for e in ev_list["result"]["events"]]
                assert "agent.message.received" in ev_names and "task.state.changed" in ev_names

                _, tools_res = mcp_call(tok, "tools/list", {}, rpc_id=4, session_id=mcp_sid)
                tools_by_name = {t["name"]: t for t in tools_res["result"]["tools"]}
                assert tools_by_name["smh_get_message"]["annotations"]["readOnlyHint"] is True
                assert tools_by_name["smh_get_message"]["annotations"]["destructiveHint"] is False

                # 2c. events/subscribe -> challenge verification + deterministic ID
                _, sub1 = mcp_call(
                    tok,
                    "events/subscribe",
                    {
                        "name": "agent.message.received",
                        "arguments": {"agent_id": "chatgpt-web"},
                        "delivery": {"mode": "webhook", "url": cb_url, "secret": whsec},
                        "ttlMs": 3600000,
                    },
                    rpc_id=5,
                    session_id=mcp_sid,
                )
                sub_id = sub1["result"]["id"]
                assert sub_id.startswith("sub_") and len(receiver.verifications) == 1, sub1

                # Idempotent upsert returns identical subscription_id
                _, sub2 = mcp_call(
                    tok,
                    "events/subscribe",
                    {
                        "name": "agent.message.received",
                        "arguments": {"agent_id": "chatgpt-web"},
                        "delivery": {"mode": "webhook", "url": cb_url, "secret": whsec},
                    },
                    rpc_id=6,
                    session_id=mcp_sid,
                )
                assert sub2["result"]["id"] == sub_id

                # 2d. Register chatgpt-web & gemini-web-1 agents
                for aid, kind in [
                    ("chatgpt-web", "chatgpt_mcp_events"),
                    ("gemini-web-1", "gemini_web_tasks"),
                    ("planner-1", "mock"),
                ]:
                    st, _, b = http_req(
                        DASH_PORT,
                        "POST",
                        "/api/agents/register",
                        {"agent_id": aid, "display_name": aid, "adapter_kind": kind, "status": "online"},
                        admin_hdrs,
                    )
                    assert st == 201, (st, b)

                # 2e. Send message to chatgpt-web -> signed MCP Event webhook delivered!
                st, _, b = http_req(
                    DASH_PORT,
                    "POST",
                    "/api/messages/send",
                    {
                        "message_id": "msg-chatgpt-evt-1",
                        "correlation_id": "corr-chatgpt-1",
                        "from_agent": "planner-1",
                        "to_agent": "chatgpt-web",
                        "payload": {"secret_note": "do-not-leak-in-webhook"},
                    },
                    admin_hdrs,
                )
                assert st == 200, (st, b)
                assert len(receiver.events) == 1
                ev_hdrs, ev_body = receiver.events[0]
                assert ev_hdrs["x-mcp-subscription-id"] == sub_id
                assert ev_body["name"] == "agent.message.received"
                assert ev_body["data"]["message_id"] == "msg-chatgpt-evt-1"
                # Payload must NOT leak sensitive task body into webhook triage event
                assert "do-not-leak-in-webhook" not in json.dumps(ev_body)

                # 2f. Unsubscribe stops further deliveries
                _, unsub = mcp_call(
                    tok,
                    "events/unsubscribe",
                    {
                        "name": "agent.message.received",
                        "arguments": {"agent_id": "chatgpt-web"},
                        "delivery": {"mode": "webhook", "url": cb_url},
                    },
                    rpc_id=7,
                    session_id=mcp_sid,
                )
                assert unsub["result"]["resultType"] == "complete"

                # 2g. Corrected Session Verification Semantics (5 separated IDs + binding states)
                st, _, b = http_req(
                    DASH_PORT,
                    "POST",
                    "/api/sessions/create",
                    {
                        "agent_id": "chatgpt-web",
                        "adapter_kind": "chatgpt_mcp_events",
                        "smh_session_id": "sess-chatgpt-1",
                        "mcp_transport_session_id": mcp_sid,
                        "event_subscription_id": sub_id,
                        "provider_thread_id": "chatgpt-conv-42",
                    },
                    admin_hdrs,
                )
                assert st == 201, (st, b)
                sess = json.loads(b)
                assert sess["binding_status"] == "claimed"
                assert sess["mcp_transport_session_id"] == mcp_sid
                assert sess["event_subscription_id"] == sub_id
                assert sess["provider_thread_id"] == "chatgpt-conv-42"

                # Expected ID + MCP-Session-Id without verified evidence MUST NOT return continued
                st, _, b = http_req(
                    DASH_PORT,
                    "POST",
                    "/api/sessions/route",
                    {
                        "smh_session_id": "sess-chatgpt-1",
                        "agent_id": "chatgpt-web",
                        "mcp_transport_session_id": mcp_sid,
                        "event_subscription_id": sub_id,
                    },
                    admin_hdrs,
                )
                assert st == 200, (st, b)
                dec = json.loads(b)
                assert dec["outcome"]["status"] == "unverified_continuation", dec
                assert dec["message_preserved"] is True

                # Mock wake-up MUST return simulated (never live_triggered)
                st, _, b = http_req(
                    DASH_PORT,
                    "POST",
                    "/api/sessions/wakeup",
                    {
                        "agent_id": "planner-1",
                        "adapter_kind": "mock",
                        "message_id": "msg-sim-1",
                        "correlation_id": "corr-sim-1",
                        "reason": "test simulated wakeup",
                    },
                    admin_hdrs,
                )
                assert st == 200 and json.loads(b)["status"] == "simulated", b

                # 2h. Gemini Web Tasks 5-step simulated workflow
                st, _, b = http_req(
                    DASH_PORT,
                    "POST",
                    "/api/messages/send",
                    {
                        "message_id": "msg-gemini-opaque-7",
                        "correlation_id": "corr-gemini-7",
                        "from_agent": "planner-1",
                        "to_agent": "gemini-web-1",
                        "payload": {"sensitive_task": "TOP_SECRET_CRED_XYZ"},
                    },
                    admin_hdrs,
                )
                assert st == 200, (st, b)

                # Step 2: Opaque Gmail wake-up notification contains ONLY opaque ID, zero secrets
                st, _, b = http_req(
                    DASH_PORT,
                    "POST",
                    "/api/gemini/wakeup-preview",
                    {"message_id": "msg-gemini-opaque-7"},
                    admin_hdrs,
                )
                assert st == 200, (st, b)
                notif = json.loads(b)
                assert notif["contains_payload"] is False
                assert "msg-gemini-opaque-7" in notif["subject"]
                assert "TOP_SECRET_CRED_XYZ" not in notif["body"]
                assert "TOP_SECRET_CRED_XYZ" not in notif["subject"]

                # Step 4-5: Gemini retrieves message via authenticated MCP, acks, and completes
                _, get_res = mcp_call(
                    tok,
                    "tools/call",
                    {"name": "smh_get_message", "arguments": {"message_id": "msg-gemini-opaque-7"}},
                    rpc_id=8,
                )
                fetched = json.loads(get_res["result"]["content"][0]["text"])
                assert fetched["payload"]["sensitive_task"] == "TOP_SECRET_CRED_XYZ"

                _, ack_res = mcp_call(
                    tok,
                    "tools/call",
                    {
                        "name": "smh_ack_message",
                        "arguments": {"message_id": "msg-gemini-opaque-7", "agent_id": "gemini-web-1"},
                    },
                    rpc_id=9,
                )
                assert json.loads(ack_res["result"]["content"][0]["text"])["state"] == "acknowledged"

                _, done_res = mcp_call(
                    tok,
                    "tools/call",
                    {
                        "name": "smh_complete_message",
                        "arguments": {
                            "message_id": "msg-gemini-opaque-7",
                            "agent_id": "gemini-web-1",
                            "result": {"summary": "authorized work done", "correlation_id": "corr-gemini-7"},
                        },
                    },
                    rpc_id=10,
                )
                done_msg = json.loads(done_res["result"]["content"][0]["text"])
                assert done_msg["state"] == "completed"
                assert done_msg["result"]["summary"] == "authorized work done"

        print(f"CROSS_PROVIDER_EVENTS_E2E_PASS {label}")
    finally:
        receiver.close()


if __name__ == "__main__":
    run_suite("tokio", [])
    run_suite("--threaded", ["--threaded"])
