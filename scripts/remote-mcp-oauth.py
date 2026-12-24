"""Milestone 4 verification: Remote MCP Streamable HTTP, OAuth 2.1 + PKCE, DCR, route isolation, and reverse-proxy trust."""
from base64 import urlsafe_b64encode
from contextlib import contextmanager
from hashlib import sha256
from http.client import HTTPConnection
from pathlib import Path
from queue import Queue
from subprocess import PIPE, Popen
from tempfile import TemporaryDirectory
from threading import Thread
from time import sleep
from urllib.parse import parse_qs, urlencode, urlparse
import json
import os
import re
import secrets
import sys

HTTPS = "https:" + "//"
HTTP = "http:" + "//"
PUBLIC_HOST = "mcp.smh.test"
PUBLIC_ORIGIN = HTTPS + PUBLIC_HOST
ADMIN_ORIGIN = HTTP + "127.0.0.1:8787"

password = secrets.token_urlsafe(32)
env = dict(os.environ, SMH_ADMIN_USER="admin", SMH_ADMIN_PASSWORD=password)
cookie = ""

exe = Path(__file__).resolve().parents[1] / "target/debug/smh-server"
if sys.platform == "win32":
    exe = exe.with_suffix(".exe")


@contextmanager
def hub(directory):
    cmd = [
        exe,
        "127.0.0.1:0",
        "--dashboard",
        "--mcp-listen",
        "127.0.0.1:0",
        "--public-origin",
        PUBLIC_ORIGIN,
        "--trust-proxy",
        *sys.argv[1:],
    ]
    p = Popen(cmd, cwd=directory, env=env, stdout=PIPE, text=True)
    try:
        line1 = p.stdout.readline().strip()
        assert line1.startswith("LISTENING "), line1
        line2 = p.stdout.readline().strip()
        assert line2.startswith("HUB_FINGERPRINT "), line2
        line3 = p.stdout.readline().strip()
        assert line3.startswith("MCP_LISTENING "), line3
        dev_port = int(line1.split(":")[-1])
        fp = line2.split()[1]
        mcp_port = int(line3.split(":")[-1])
        yield p, dev_port, fp, mcp_port
    finally:
        p.kill()
        p.wait(timeout=5)
        p.stdout.close()


@contextmanager
def client(directory, port, fp, device_id="dev-oauth"):
    cli = Path(__file__).resolve().parents[1] / "target/debug/smh-client"
    if sys.platform == "win32":
        cli = cli.with_suffix(".exe")
    key_dir = Path(directory) / f"keys-{device_id}"
    key_dir.mkdir(exist_ok=True)
    p = Popen(
        [
            cli,
            f"127.0.0.1:{port}",
            device_id,
            "--hub-fingerprint",
            fp,
            "--allow-dir",
            str(directory),
            "--transport",
            "ws",
        ],
        cwd=directory,
        env=dict(os.environ, SMH_KEY_DIR=str(key_dir)),
        stdout=PIPE,
        stderr=PIPE,
        text=True,
    )
    q = Queue()

    def pump():
        for line in p.stdout:
            q.put(line.strip())
        q.put(None)

    def expect(prefix):
        while True:
            line = q.get(timeout=15)
            assert line is not None, f"client EOF waiting for {prefix}"
            if line.startswith(prefix):
                return line

    Thread(target=pump, daemon=True).start()
    try:
        code = expect("PAIR ").split()[1]
        st, _, _ = admin_req(
            "POST",
            "/approve",
            urlencode({"code": code}),
            {"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert st == 303, f"approve failed: {st}"
        expect(f"ONLINE {device_id}")
        yield p
    finally:
        p.kill()
        p.wait(timeout=5)
        p.stdout.close()
        p.stderr.close()


def http_req(port, method, path, body=None, headers=None):
    c = HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        hdrs = dict(headers or {})
        if isinstance(body, str):
            body = body.encode("utf-8")
        c.request(method, path, body=body, headers=hdrs)
        r = c.getresponse()
        data = r.read().decode("utf-8", errors="replace")
        return r.status, dict(r.getheaders()), data
    finally:
        c.close()


def admin_req(method, path, body=None, headers=None):
    hdrs = dict(headers or {})
    if cookie:
        hdrs["Cookie"] = cookie
    if method == "POST":
        hdrs.setdefault("Origin", ADMIN_ORIGIN)
    return http_req(8787, method, path, body, hdrs)


def public_req(port, method, path, body=None, headers=None, host=PUBLIC_HOST, forwarded=True):
    hdrs = dict(headers or {})
    if forwarded:
        hdrs.setdefault("Host", f"127.0.0.1:{port}")
        hdrs.setdefault("X-Forwarded-Host", host)
        hdrs.setdefault("X-Forwarded-Proto", "https")
    else:
        hdrs.setdefault("Host", host)
    return http_req(port, method, path, body, hdrs)


def pkce_pair():
    verifier = secrets.token_urlsafe(48)
    challenge = urlsafe_b64encode(sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    return verifier, challenge


def header_ci(hdrs, name):
    target = name.lower()
    for k, v in hdrs.items():
        if k.lower() == target:
            return v
    return None


def admin_login():
    global cookie
    st, hdrs, _ = admin_req(
        "POST",
        "/login",
        urlencode({"user": "admin", "password": password}),
        {"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert st == 303, f"admin login failed: {st}"
    cookie = header_ci(hdrs, "Set-Cookie").split(";")[0]


def mcp_post(port, token, payload, session_id=None, accept="application/json, text/event-stream"):
    hdrs = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": accept,
    }
    if session_id:
        hdrs["MCP-Session-Id"] = session_id
    return public_req(port, "POST", "/mcp", json.dumps(payload), hdrs)


def parse_mcp_body(hdrs, body):
    ct = (header_ci(hdrs, "Content-Type") or "").lower()
    if "text/event-stream" in ct:
        for line in body.splitlines():
            if line.startswith("data:"):
                return json.loads(line[5:].strip())
        raise AssertionError(f"no SSE data line in {body!r}")
    return json.loads(body)


def main():
    with TemporaryDirectory() as d:
        Path(d, "hello.txt").write_text("milestone4", encoding="utf-8")
        with hub(d) as (_, dev_port, fp, mcp_port):
            admin_login()

            # 1. Admin route isolation on public MCP listener
            for m, p in [
                ("GET", "/"),
                ("GET", "/login"),
                ("GET", "/audit"),
                ("POST", "/tokens/create"),
                ("POST", "/tokens/acl"),
                ("POST", "/tokens/revoke"),
            ]:
                st, _, _ = public_req(mcp_port, m, p)
                assert st == 404, f"admin route {m} {p} leaked on public listener: {st}"

            # 2. Host & Origin validation
            st, _, _ = public_req(mcp_port, "GET", "/.well-known/oauth-protected-resource", host="evil.example", forwarded=False)
            assert st == 404, f"untrusted Host should be 404, got {st}"
            st, _, _ = public_req(mcp_port, "POST", "/mcp", "{}", {"Origin": HTTPS + "evil.example", "Content-Type": "application/json"})
            assert st == 403, f"untrusted Origin should be 403, got {st}"

            # 3. Unauthenticated /mcp returns 401 with RFC 9728 WWW-Authenticate
            st, hdrs, _ = public_req(mcp_port, "POST", "/mcp", "{}", {"Content-Type": "application/json"})
            assert st == 401, f"expected 401, got {st}"
            www = header_ci(hdrs, "WWW-Authenticate") or ""
            assert f'resource_metadata="{PUBLIC_ORIGIN}/.well-known/oauth-protected-resource"' in www, www

            # 4. Discovery metadata (RFC 9728 + RFC 8414)
            for well_known in ["/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"]:
                st, _, body = public_req(mcp_port, "GET", well_known)
                assert st == 200, (well_known, st)
                meta = json.loads(body)
                assert meta["resource"] == f"{PUBLIC_ORIGIN}/mcp", meta
                assert meta["authorization_servers"] == [PUBLIC_ORIGIN], meta

            st, _, body = public_req(mcp_port, "GET", "/.well-known/oauth-authorization-server")
            assert st == 200, st
            as_meta = json.loads(body)
            assert as_meta["authorization_endpoint"] == f"{PUBLIC_ORIGIN}/oauth/authorize", as_meta
            assert as_meta["token_endpoint"] == f"{PUBLIC_ORIGIN}/oauth/token", as_meta
            assert as_meta["registration_endpoint"] == f"{PUBLIC_ORIGIN}/oauth/register", as_meta
            assert as_meta["code_challenge_methods_supported"] == ["S256"], as_meta

            # 5. Dynamic Client Registration (RFC 7591)
            st, _, _ = public_req(
                mcp_port,
                "POST",
                "/oauth/register",
                json.dumps({"client_name": "Bad", "redirect_uris": [HTTP + "evil.example/cb"]}),
                {"Content-Type": "application/json"},
            )
            assert st == 400, f"insecure redirect_uri should be rejected: {st}"

            redirect_uri = HTTPS + "chatgpt.com/connector_platform_oauth_redirect"
            st, _, body = public_req(
                mcp_port,
                "POST",
                "/oauth/register",
                json.dumps({
                    "client_name": "ChatGPT",
                    "redirect_uris": [redirect_uri],
                    "token_endpoint_auth_method": "none",
                }),
                {"Content-Type": "application/json"},
            )
            assert st == 201, (st, body)
            client_id = json.loads(body)["client_id"]

            # 6. OAuth 2.1 Authorization Code + PKCE S256
            st, _, _ = public_req(
                mcp_port,
                "GET",
                "/oauth/authorize?" + urlencode({
                    "response_type": "code",
                    "client_id": client_id,
                    "redirect_uri": redirect_uri,
                }),
            )
            assert st == 400, f"missing PKCE should be 400, got {st}"

            verifier, challenge = pkce_pair()
            state = secrets.token_urlsafe(12)
            auth_q = urlencode({
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": state,
                "scope": "mcp:tools",
                "resource": f"{PUBLIC_ORIGIN}/mcp",
            })
            st, _, html = public_req(mcp_port, "GET", f"/oauth/authorize?{auth_q}")
            assert st == 200, (st, html[:200])
            m = re.search(r'name="csrf"\s+value="([^"]+)"', html)
            assert m, html[:300]
            csrf1 = m.group(1)

            # Wrong password -> 401
            st, _, _ = public_req(
                mcp_port,
                "POST",
                "/oauth/authorize",
                urlencode({
                    "csrf": csrf1,
                    "user": "admin",
                    "password": "wrong-password",
                    "integration": "chatgpt-remote",
                    "devices": "dev-oauth",
                    "plugins": "sysinfo",
                    "decision": "approve",
                }),
                {"Content-Type": "application/x-www-form-urlencoded", "Origin": PUBLIC_ORIGIN},
            )
            assert st == 401, f"wrong password should be 401, got {st}"

            # Deny -> 302 with error=access_denied
            st, hdrs, _ = public_req(
                mcp_port,
                "POST",
                "/oauth/authorize",
                urlencode({"csrf": csrf1, "decision": "deny"}),
                {"Content-Type": "application/x-www-form-urlencoded", "Origin": PUBLIC_ORIGIN},
            )
            assert st == 302, st
            loc = urlparse(header_ci(hdrs, "Location"))
            qs = parse_qs(loc.query)
            assert qs.get("error") == ["access_denied"] and qs.get("state") == [state], qs

            # Fresh consent form -> Approve with scoped ACL (dev-oauth + sysinfo only)
            def approve_flow(v_challenge, integration_name="chatgpt-remote", devices="dev-oauth", plugins="sysinfo"):
                q = urlencode({
                    "response_type": "code",
                    "client_id": client_id,
                    "redirect_uri": redirect_uri,
                    "code_challenge": v_challenge,
                    "code_challenge_method": "S256",
                    "state": state,
                    "scope": "mcp:tools",
                    "resource": f"{PUBLIC_ORIGIN}/mcp",
                })
                st_, _, html_ = public_req(mcp_port, "GET", f"/oauth/authorize?{q}")
                assert st_ == 200, st_
                csrf_ = re.search(r'name="csrf"\s+value="([^"]+)"', html_).group(1)
                st_, hdrs_, _ = public_req(
                    mcp_port,
                    "POST",
                    "/oauth/authorize",
                    urlencode({
                        "csrf": csrf_,
                        "user": "admin",
                        "password": password,
                        "integration": integration_name,
                        "devices": devices,
                        "plugins": plugins,
                        "decision": "approve",
                    }),
                    {"Content-Type": "application/x-www-form-urlencoded", "Origin": PUBLIC_ORIGIN},
                )
                assert st_ == 302, st_
                q_ = parse_qs(urlparse(header_ci(hdrs_, "Location")).query)
                assert q_.get("state") == [state] and "code" in q_, q_
                return q_["code"][0]

            # 7. Token exchange: wrong verifier fails, valid verifier succeeds, replay fails
            bad_code = approve_flow(challenge)
            st, _, body = public_req(
                mcp_port,
                "POST",
                "/oauth/token",
                urlencode({
                    "grant_type": "authorization_code",
                    "code": bad_code,
                    "redirect_uri": redirect_uri,
                    "client_id": client_id,
                    "code_verifier": "wrong-verifier-" + "x" * 40,
                }),
                {"Content-Type": "application/x-www-form-urlencoded"},
            )
            assert st == 400, (st, body)

            auth_code = approve_flow(challenge)
            st, _, body = public_req(
                mcp_port,
                "POST",
                "/oauth/token",
                urlencode({
                    "grant_type": "authorization_code",
                    "code": auth_code,
                    "redirect_uri": redirect_uri,
                    "client_id": client_id,
                    "code_verifier": verifier,
                }),
                {"Content-Type": "application/x-www-form-urlencoded"},
            )
            assert st == 200, (st, body)
            tok = json.loads(body)
            at1 = tok["access_token"]
            rt1 = tok["refresh_token"]
            assert at1.startswith("smh_at_") and rt1.startswith("smh_rt_"), tok
            assert tok["token_type"] == "Bearer" and tok["expires_in"] == 3600, tok

            # Replay same auth code -> 400
            st, _, _ = public_req(
                mcp_port,
                "POST",
                "/oauth/token",
                urlencode({
                    "grant_type": "authorization_code",
                    "code": auth_code,
                    "redirect_uri": redirect_uri,
                    "client_id": client_id,
                    "code_verifier": verifier,
                }),
                {"Content-Type": "application/x-www-form-urlencoded"},
            )
            assert st == 400, f"replayed auth code should fail: {st}"

            # 8. MCP Streamable HTTP (/mcp) with OAuth token + WSS device
            with client(d, dev_port, fp, "dev-oauth"):
                st, hdrs, body = mcp_post(
                    mcp_port,
                    at1,
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2025-06-18",
                            "capabilities": {},
                            "clientInfo": {"name": "chatgpt-test", "version": "1.0"},
                        },
                    },
                )
                assert st == 200, (st, body)
                sid = header_ci(hdrs, "MCP-Session-Id")
                assert sid and len(sid) >= 16, hdrs
                init_resp = parse_mcp_body(hdrs, body)
                assert init_resp["result"]["protocolVersion"] == "2025-06-18", init_resp

                # Notification -> 202
                st, _, _ = mcp_post(
                    mcp_port,
                    at1,
                    {"jsonrpc": "2.0", "method": "notifications/initialized"},
                    session_id=sid,
                )
                assert st == 202, st

                # GET /mcp SSE stream
                st, hdrs, body = public_req(
                    mcp_port,
                    "GET",
                    "/mcp",
                    headers={
                        "Authorization": f"Bearer {at1}",
                        "Accept": "text/event-stream",
                        "MCP-Session-Id": sid,
                    },
                )
                assert st == 200 and "text/event-stream" in (header_ci(hdrs, "Content-Type") or "").lower(), (st, hdrs)

                # list_devices sees dev-oauth
                st, hdrs, body = mcp_post(
                    mcp_port,
                    at1,
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "list_devices", "arguments": {}}},
                    session_id=sid,
                )
                assert st == 200, (st, body)
                devs_txt = parse_mcp_body(hdrs, body)["result"]["content"][0]["text"]
                assert "dev-oauth" in devs_txt, devs_txt

                # device_info allowed by sysinfo ACL
                st, hdrs, body = mcp_post(
                    mcp_port,
                    at1,
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "device_info", "arguments": {"device": "dev-oauth"}},
                    },
                    session_id=sid,
                )
                assert st == 200, (st, body)
                di = parse_mcp_body(hdrs, body)["result"]
                assert not di.get("isError"), di

                # list_files denied by initial OAuth consent ACL (plugins=sysinfo)
                st, hdrs, body = mcp_post(
                    mcp_port,
                    at1,
                    {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {"name": "list_files", "arguments": {"device": "dev-oauth", "path": "."}},
                    },
                    session_id=sid,
                )
                assert st == 200, (st, body)
                lf_denied = parse_mcp_body(hdrs, body)["result"]
                assert lf_denied.get("isError") is True, lf_denied

                # Expand ACL via private admin dashboard
                st, _, _ = admin_req(
                    "POST",
                    "/tokens/acl",
                    urlencode({"name": "chatgpt-remote", "devices": "dev-oauth", "plugins": "sysinfo,files"}),
                    {"Content-Type": "application/x-www-form-urlencoded"},
                )
                assert st == 303, st

                # list_files now succeeds
                st, hdrs, body = mcp_post(
                    mcp_port,
                    at1,
                    {
                        "jsonrpc": "2.0",
                        "id": 5,
                        "method": "tools/call",
                        "params": {"name": "list_files", "arguments": {"device": "dev-oauth", "path": "."}},
                    },
                    session_id=sid,
                )
                assert st == 200, (st, body)
                lf_ok = parse_mcp_body(hdrs, body)["result"]
                assert not lf_ok.get("isError") and "hello.txt" in lf_ok["content"][0]["text"], lf_ok

                # 9. Refresh token rotation
                st, _, body = public_req(
                    mcp_port,
                    "POST",
                    "/oauth/token",
                    urlencode({
                        "grant_type": "refresh_token",
                        "refresh_token": rt1,
                        "client_id": client_id,
                    }),
                    {"Content-Type": "application/x-www-form-urlencoded"},
                )
                assert st == 200, (st, body)
                tok2 = json.loads(body)
                at2, rt2 = tok2["access_token"], tok2["refresh_token"]
                assert at2 != at1 and rt2 != rt1, tok2

                # Old access token rejected, old refresh token rejected
                st, _, _ = mcp_post(mcp_port, at1, {"jsonrpc": "2.0", "id": 6, "method": "tools/list"}, session_id=sid)
                assert st == 401, f"rotated-out access token should be 401, got {st}"
                st, _, _ = public_req(
                    mcp_port,
                    "POST",
                    "/oauth/token",
                    urlencode({"grant_type": "refresh_token", "refresh_token": rt1, "client_id": client_id}),
                    {"Content-Type": "application/x-www-form-urlencoded"},
                )
                assert st == 400, f"rotated-out refresh token should be 400, got {st}"

                # New access token works and keeps updated ACL
                st, hdrs, body = mcp_post(
                    mcp_port,
                    at2,
                    {
                        "jsonrpc": "2.0",
                        "id": 7,
                        "method": "tools/call",
                        "params": {"name": "list_files", "arguments": {"device": "dev-oauth", "path": "."}},
                    },
                    session_id=sid,
                )
                assert st == 200, (st, body)
                assert not parse_mcp_body(hdrs, body)["result"].get("isError")

                # 10. Static integration token compatibility on public /mcp
                st, _, page = admin_req(
                    "POST",
                    "/tokens/create",
                    urlencode({"name": "StaticBot"}),
                    {"Content-Type": "application/x-www-form-urlencoded"},
                )
                assert st == 200, st
                m_tok = re.search(r"smh_[0-9a-f]{32,}", page)
                assert m_tok, page[:400]
                static_tok = m_tok.group(0)
                st, hdrs, body = mcp_post(
                    mcp_port,
                    static_tok,
                    {"jsonrpc": "2.0", "id": 8, "method": "tools/list"},
                )
                assert st == 200 and "list_devices" in body, (st, body)

                # 11. Session DELETE & live dashboard revocation
                st, _, _ = public_req(
                    mcp_port,
                    "DELETE",
                    "/mcp",
                    headers={"Authorization": f"Bearer {at2}", "MCP-Session-Id": sid},
                )
                assert st == 204, st
                st, _, _ = mcp_post(mcp_port, at2, {"jsonrpc": "2.0", "id": 9, "method": "tools/list"}, session_id=sid)
                assert st == 404, f"deleted session should return 404, got {st}"

                st, _, _ = admin_req(
                    "POST",
                    "/tokens/revoke",
                    urlencode({"name": "chatgpt-remote"}),
                    {"Content-Type": "application/x-www-form-urlencoded"},
                )
                assert st == 303, st
                st, _, _ = mcp_post(mcp_port, at2, {"jsonrpc": "2.0", "id": 10, "method": "tools/list"})
                assert st == 401, f"revoked OAuth access token should be 401, got {st}"
                st, _, _ = public_req(
                    mcp_port,
                    "POST",
                    "/oauth/token",
                    urlencode({"grant_type": "refresh_token", "refresh_token": rt2, "client_id": client_id}),
                    {"Content-Type": "application/x-www-form-urlencoded"},
                )
                assert st == 400, f"revoked OAuth refresh token should be 400, got {st}"

            # 12. Audit log verification on private admin dashboard
            st, _, body = admin_req("GET", "/audit")
            assert st == 200, st
            events = json.loads(body)
            actions = {e["action"] for e in events}
            for expected in [
                "oauth_register",
                "oauth_deny",
                "oauth_approve",
                "oauth_token",
                "oauth_refresh",
                "device_info",
                "list_files",
                "token_acl_update",
                "token_create",
                "token_revoke",
            ]:
                assert expected in actions, f"missing audit action {expected!r} in {sorted(actions)}"
            lf_outcomes = {e["outcome"] for e in events if e["action"] == "list_files"}
            assert "denied" in lf_outcomes and "ok" in lf_outcomes, lf_outcomes

    print("OK", " ".join(sys.argv[1:]) or "tokio")


if __name__ == "__main__":
    main()
