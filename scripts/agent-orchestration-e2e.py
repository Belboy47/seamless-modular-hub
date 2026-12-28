"""End-to-end verification of SMH multi-agent communication, session routing, task orchestration, checkpoint recovery across hub restart, metrics, and ctl CLI."""
from contextlib import contextmanager
from http.client import HTTPConnection
from pathlib import Path
from subprocess import PIPE, Popen, run
from tempfile import TemporaryDirectory
from urllib.parse import urlencode
import json
import os
import secrets
import sys

HTTP = "http:" + "//"
ORIGIN = HTTP + "127.0.0.1:8787"

password = secrets.token_urlsafe(32)
base_env = dict(os.environ, SMH_ADMIN_USER="admin", SMH_ADMIN_PASSWORD=password)
admin_cookie = ""

exe = Path(__file__).resolve().parents[1] / "target/debug/smh-server"
if sys.platform == "win32":
    exe = exe.with_suffix(".exe")


@contextmanager
def hub(directory):
    p = Popen(
        [exe, "127.0.0.1:0", "--dashboard", *sys.argv[1:]],
        cwd=directory,
        env=base_env,
        stdout=PIPE,
        stderr=PIPE,
        text=True,
    )
    try:
        l1 = p.stdout.readline().strip()
        assert l1.startswith("LISTENING "), l1
        l2 = p.stdout.readline().strip()
        assert l2.startswith("HUB_FINGERPRINT "), l2
        yield p
    finally:
        p.kill()
        p.wait(timeout=5)
        p.stdout.close()
        p.stderr.close()


def req(method, path, body=None, token=None, use_admin=False, content_type=None):
    c = HTTPConnection("127.0.0.1", 8787, timeout=10)
    try:
        hdrs = {}
        if use_admin and admin_cookie:
            hdrs["Cookie"] = admin_cookie
        if token:
            hdrs["Authorization"] = f"Bearer {token}"
        if method == "POST":
            hdrs["Origin"] = ORIGIN
        raw = None
        if body is not None:
            if isinstance(body, (dict, list)):
                raw = json.dumps(body).encode("utf-8")
                hdrs["Content-Type"] = content_type or "application/json"
            elif isinstance(body, str):
                raw = body.encode("utf-8")
                if content_type:
                    hdrs["Content-Type"] = content_type
            else:
                raw = body
        c.request(method, path, body=raw, headers=hdrs)
        r = c.getresponse()
        text = r.read().decode("utf-8", errors="replace")
        return r.status, dict(r.getheaders()), text
    finally:
        c.close()


def login_admin():
    global admin_cookie
    st, hdrs, _ = req(
        "POST",
        "/login",
        urlencode({"user": "admin", "password": password}),
        content_type="application/x-www-form-urlencoded",
    )
    assert st == 303, f"admin login failed: {st}"
    for k, v in hdrs.items():
        if k.lower() == "set-cookie":
            admin_cookie = v.split(";")[0]
            return
    raise AssertionError("missing Set-Cookie")


def run_ctl(*args):
    res = run([str(exe), "ctl", *args], env=base_env, capture_output=True, text=True, timeout=10)
    assert res.returncode == 0, f"ctl {args} failed: {res.stderr} {res.stdout}"
    return json.loads(res.stdout)


def main():
    with TemporaryDirectory() as d:
        executed_ops = []

        # --- Phase A: Initial hub run (registration, messaging, sessions, tasks, checkpoint) ---
        with hub(d):
            login_admin()

            # 1. Unauthorized check
            st, _, _ = req("GET", "/api/agents")
            assert st == 401, st

            # 2. Register agents (planner, worker, worker-2, github-agent, cli-agent)
            def reg_agent(aid, adapter, caps, status="online"):
                st_, _, body_ = req(
                    "POST",
                    "/api/agents/register",
                    {
                        "agent_id": aid,
                        "display_name": aid,
                        "adapter_kind": adapter,
                        "capabilities": caps,
                        "status": status,
                    },
                    use_admin=True,
                )
                assert st_ == 201, (st_, body_)
                return json.loads(body_)["token"]

            tok_planner = reg_agent("agent-planner", "mock", ["plan", "orchestrate"], "online")
            tok_worker = reg_agent("agent-worker", "mock", ["analyze", "code"], "offline")
            tok_worker2 = reg_agent("agent-worker-2", "mock", ["analyze"], "online")
            _tok_gh = reg_agent("agent-gh", "github_events", ["wakeup"], "online")
            _tok_cli = reg_agent("agent-cli", "codex_cli", ["code"], "online")

            # Security: non-admin cannot register agents; agent cannot spoof sender or poll other inbox
            st, _, _ = req(
                "POST",
                "/api/agents/register",
                {"agent_id": "rogue", "adapter_kind": "mock"},
                token=tok_planner,
            )
            assert st == 403, st
            st, _, _ = req(
                "POST",
                "/api/messages/send",
                {"from_agent": "agent-worker", "to_agent": "agent-planner", "payload": {}},
                token=tok_planner,
            )
            assert st == 403, st
            st, _, _ = req(
                "POST",
                "/api/messages/poll",
                {"agent_id": "agent-worker"},
                token=tok_planner,
            )
            assert st == 403, st

            # 3. Offline recipient queuing + duplicate detection + 5-stage delivery lifecycle
            st, _, body = req(
                "POST",
                "/api/messages/send",
                {
                    "message_id": "msg-offline-1",
                    "correlation_id": "corr-offline-1",
                    "from_agent": "agent-planner",
                    "to_agent": "agent-worker",
                    "kind": "direct",
                    "payload": {"ping": "while-offline"},
                    "max_retries": 1,
                    "retry_backoff_secs": 0,
                },
                token=tok_planner,
            )
            assert st == 200, (st, body)
            out = json.loads(body)
            assert out["duplicate"] is False and out["message"]["state"] == "accepted"

            # Duplicate message_id returns existing without duplicating
            st, _, body = req(
                "POST",
                "/api/messages/send",
                {
                    "message_id": "msg-offline-1",
                    "from_agent": "agent-planner",
                    "to_agent": "agent-worker",
                    "payload": {"ping": "duplicate-ignored"},
                },
                token=tok_planner,
            )
            assert st == 200 and json.loads(body)["duplicate"] is True

            # Worker comes online and polls inbox -> delivered -> ack -> in_progress -> completed
            st, _, _ = req(
                "POST",
                "/api/agents/status",
                {"agent_id": "agent-worker", "status": "online"},
                token=tok_worker,
            )
            assert st == 200
            st, _, body = req("POST", "/api/messages/poll", {"agent_id": "agent-worker"}, token=tok_worker)
            assert st == 200
            msgs = json.loads(body)
            assert len(msgs) == 1 and msgs[0]["state"] == "delivered"
            st, _, b = req("POST", "/api/messages/ack", {"message_id": "msg-offline-1"}, token=tok_worker)
            assert st == 200 and json.loads(b)["state"] == "acknowledged"
            st, _, b = req("POST", "/api/messages/start", {"message_id": "msg-offline-1"}, token=tok_worker)
            assert st == 200 and json.loads(b)["state"] == "in_progress"
            st, _, b = req(
                "POST",
                "/api/messages/complete",
                {"message_id": "msg-offline-1", "result": {"pong": True}},
                token=tok_worker,
            )
            assert st == 200 and json.loads(b)["state"] == "completed"

            # 4. Retry exhaustion
            req(
                "POST",
                "/api/messages/send",
                {
                    "message_id": "msg-retry-exhaust",
                    "from_agent": "agent-planner",
                    "to_agent": "agent-worker",
                    "payload": {"flaky": True},
                    "max_retries": 1,
                    "retry_backoff_secs": 0,
                },
                token=tok_planner,
            )
            req("POST", "/api/messages/poll", {"agent_id": "agent-worker"}, token=tok_worker)
            st, _, b = req(
                "POST",
                "/api/messages/fail",
                {"message_id": "msg-retry-exhaust", "error": "transient", "retryable": True},
                token=tok_worker,
            )
            assert st == 200 and json.loads(b)["state"] == "accepted"
            req("POST", "/api/messages/poll", {"agent_id": "agent-worker"}, token=tok_worker)
            st, _, b = req(
                "POST",
                "/api/messages/fail",
                {"message_id": "msg-retry-exhaust", "error": "permanent", "retryable": True},
                token=tok_worker,
            )
            assert st == 200 and json.loads(b)["state"] == "failed"

            # 5. Session routing & wake-up separation (SMH-GH-ACK-001 scenario + binding mismatch)
            st, _, _ = req(
                "POST",
                "/api/sessions/create",
                {
                    "agent_id": "agent-gh",
                    "adapter_kind": "github_events",
                    "smh_session_id": "sess-gh-001",
                    "external_session_id": "chatgpt-conv-original",
                },
                use_admin=True,
            )
            assert st == 201
            st, _, b = req(
                "POST",
                "/api/sessions/wakeup",
                {
                    "agent_id": "agent-gh",
                    "adapter_kind": "github_events",
                    "message_id": "msg-gh-1",
                    "correlation_id": "corr-gh-1",
                    "reason": "SMH-GH-ACK-001 PR #1 SMH-WAKE-TEST-007",
                },
                use_admin=True,
            )
            assert st == 200 and json.loads(b)["status"] == "simulated", b
            st, _, b = req(
                "POST",
                "/api/messages/send",
                {
                    "message_id": "msg-gh-1",
                    "session_id": "sess-gh-001",
                    "observed_external_session_id": "chatgpt-conv-newly-created",
                    "from_agent": "agent-planner",
                    "to_agent": "agent-gh",
                    "payload": {"continue": "existing context"},
                },
                token=tok_planner,
            )
            assert st == 200, (st, b)
            gh_out = json.loads(b)
            assert gh_out["message"]["state"] == "unsupported_continuation", gh_out
            assert gh_out["session_route"]["status"] == "unsupported_continuation", gh_out

            # CLI adapter: binding mismatch detection
            req(
                "POST",
                "/api/sessions/create",
                {
                    "agent_id": "agent-cli",
                    "adapter_kind": "codex_cli",
                    "smh_session_id": "sess-cli-001",
                    "external_session_id": "codex-ext-1",
                },
                use_admin=True,
            )
            st, _, b = req(
                "POST",
                "/api/sessions/route",
                {
                    "smh_session_id": "sess-cli-001",
                    "agent_id": "agent-cli",
                    "observed_external_id": "codex-ext-WRONG",
                },
                use_admin=True,
            )
            assert st == 200 and json.loads(b)["outcome"]["status"] == "binding_mismatch"

            # 6. Multi-agent task orchestration: parent + dependent child + concurrent task + exclusive lease
            st, _, _ = req(
                "POST",
                "/api/tasks/create",
                {
                    "task_id": "task-analyze",
                    "owner_agent": "agent-planner",
                    "title": "Analyze repository metrics",
                    "payload": {"steps": ["step_1_fetch", "step_2_compute"]},
                    "queue_immediately": True,
                },
                token=tok_planner,
            )
            assert st == 201
            st, _, _ = req(
                "POST",
                "/api/tasks/create",
                {
                    "task_id": "task-report",
                    "parent_task_id": "task-analyze",
                    "owner_agent": "agent-planner",
                    "title": "Generate final report",
                    "payload": {"depends": "task-analyze"},
                    "depends_on": ["task-analyze"],
                    "queue_immediately": True,
                },
                token=tok_planner,
            )
            assert st == 201
            st, _, _ = req(
                "POST",
                "/api/tasks/create",
                {
                    "task_id": "task-concurrent",
                    "owner_agent": "agent-planner",
                    "title": "Independent concurrent check",
                    "payload": {"parallel": True},
                    "queue_immediately": True,
                },
                token=tok_planner,
            )
            assert st == 201

            # Dependent child cannot be assigned while parent is incomplete -> 409
            st, _, _ = req(
                "POST",
                "/api/tasks/assign",
                {"task_id": "task-report", "assigned_agent": "agent-worker"},
                token=tok_planner,
            )
            assert st == 409, f"expected 409 for unsatisfied dependency, got {st}"

            # Assign parent to agent-worker; agent-worker-2 cannot steal exclusive lease -> 409
            st, _, _ = req(
                "POST",
                "/api/tasks/assign",
                {"task_id": "task-analyze", "assigned_agent": "agent-worker"},
                token=tok_planner,
            )
            assert st == 200
            st, _, _ = req(
                "POST",
                "/api/tasks/assign",
                {"task_id": "task-analyze", "assigned_agent": "agent-worker-2"},
                token=tok_planner,
            )
            assert st == 409, f"expected 409 for double assignment, got {st}"

            # Assign concurrent task to agent-worker-2 and run both
            assert (
                req(
                    "POST",
                    "/api/tasks/assign",
                    {"task_id": "task-concurrent", "assigned_agent": "agent-worker-2"},
                    token=tok_planner,
                )[0]
                == 200
            )
            assert (
                req(
                    "POST",
                    "/api/tasks/transition",
                    {"task_id": "task-concurrent", "state": "completed", "progress_pct": 100, "result": {"ok": True}},
                    token=tok_worker2,
                )[0]
                == 200
            )

            # Worker accepts & starts task-analyze, executes step_1_fetch, saves checkpoint
            req("POST", "/api/tasks/transition", {"task_id": "task-analyze", "state": "accepted"}, token=tok_worker)
            req("POST", "/api/tasks/transition", {"task_id": "task-analyze", "state": "running", "progress_pct": 50}, token=tok_worker)
            executed_ops.append("step_1_fetch")
            st, _, _ = req(
                "POST",
                "/api/tasks/checkpoint",
                {
                    "task_id": "task-analyze",
                    "execution_state": "running",
                    "last_confirmed_op": "step_1_fetch",
                    "pending_ops": ["step_2_compute"],
                    "session_ids": ["sess-cli-001"],
                    "partial_results": {"rows": 42},
                },
                token=tok_worker,
            )
            assert st == 201
            # Hub is abruptly killed when exiting `with hub(d):`!

        # --- Phase B: Hub restarts after unexpected termination ---
        with hub(d):
            login_admin()

            # Startup reconciliation must have moved running task-analyze -> interrupted (never stuck in running)
            st, _, body = req("GET", "/api/tasks/task-analyze", token=tok_worker)
            assert st == 200, (st, body)
            twc = json.loads(body)
            assert twc["task"]["state"] == "interrupted", twc["task"]

            # Acknowledged/completed message from before crash is still persisted
            st, _, body = req("GET", "/api/messages/msg-offline-1", token=tok_worker)
            assert st == 200 and json.loads(body)["state"] == "completed"

            # Explicit recovery: worker resumes from checkpoint and skips already-confirmed step_1_fetch!
            st, _, body = req(
                "POST",
                "/api/tasks/recover",
                {"task_id": "task-analyze", "agent_id": "agent-worker"},
                token=tok_worker,
            )
            assert st == 200, (st, body)
            rec = json.loads(body)
            assert rec["task"]["state"] == "running"
            confirmed = {cp["last_confirmed_op"] for cp in rec["checkpoints"]}
            assert "step_1_fetch" in confirmed, confirmed
            for op in ["step_1_fetch", "step_2_compute"]:
                if op not in confirmed:
                    executed_ops.append(op)
            assert executed_ops == ["step_1_fetch", "step_2_compute"], f"duplicate execution detected: {executed_ops}"

            # Complete task-analyze and send correlated task_result message back to agent-planner
            st, _, _ = req(
                "POST",
                "/api/tasks/transition",
                {
                    "task_id": "task-analyze",
                    "state": "completed",
                    "progress_pct": 100,
                    "progress_note": "recovered and finished",
                    "result": {"rows": 42, "score": 99},
                },
                token=tok_worker,
            )
            assert st == 200
            st, _, _ = req(
                "POST",
                "/api/messages/send",
                {
                    "message_id": "msg-result-analyze",
                    "correlation_id": "corr-task-analyze",
                    "task_id": "task-analyze",
                    "from_agent": "agent-worker",
                    "to_agent": "agent-planner",
                    "kind": "task_result",
                    "payload": {"rows": 42, "score": 99},
                },
                token=tok_worker,
            )
            assert st == 200
            st, _, body = req("POST", "/api/messages/poll", {"agent_id": "agent-planner"}, token=tok_planner)
            assert st == 200
            planner_inbox = json.loads(body)
            assert any(
                m["correlation_id"] == "corr-task-analyze" and m["payload"]["score"] == 99
                for m in planner_inbox
            ), planner_inbox

            # Now dependent child task-report can be assigned and completed
            assert (
                req(
                    "POST",
                    "/api/tasks/assign",
                    {"task_id": "task-report", "assigned_agent": "agent-worker"},
                    token=tok_planner,
                )[0]
                == 200
            )
            assert (
                req(
                    "POST",
                    "/api/tasks/transition",
                    {"task_id": "task-report", "state": "completed", "progress_pct": 100},
                    token=tok_worker,
                )[0]
                == 200
            )

            # 7. Verify operator CLI (`smh-server ctl ...`) and research metrics
            status_out = run_ctl("status")
            assert status_out["agents"]["total"] == 5 and status_out["tasks"]["completed"] == 3, status_out
            assert len(run_ctl("agents")) == 5
            assert len(run_ctl("sessions")) == 2
            assert len(run_ctl("tasks")) == 3
            assert run_ctl("task", "task-analyze")["task"]["state"] == "completed"
            assert len(run_ctl("adapters")) >= 8
            failures = run_ctl("failures")
            assert len(failures["failed_messages"]) >= 2, failures
            metrics_out = run_ctl("metrics")
            assert metrics_out["session_continuity_failures"] >= 2, metrics_out
            assert metrics_out["recovery_time"]["count"] >= 1, metrics_out
            assert metrics_out["message_delivery_latency"]["count"] >= 3, metrics_out
            send_cli = run_ctl("send", "--to", "agent-worker", "--payload", '{"cli_test":true}')
            assert send_cli["message"]["state"] == "accepted", send_cli

    print("AGENT_ORCHESTRATION_E2E_PASS", " ".join(sys.argv[1:]) or "tokio")


if __name__ == "__main__":
    main()
