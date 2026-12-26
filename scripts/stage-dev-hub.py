#!/usr/bin/env python3
"""DEV-ONLY opt-in staging hub helper for persistent narrow GUI testing.

Manages the narrow staging ACL (`oauth-chatgpt` -> `windows-stage` +
`windows_gui_read,windows_gui_input`), per-device plugin toggles, and one-time
loopback pairing approval without revoking the paired device after every test.

Safety boundaries:
- Loopback dashboard only (127.0.0.1:<port>)
- Never writes wildcard ACLs; never modifies unrelated integrations
- Never prints admin passwords, session cookies, or pairing codes
- Python 3.6+ standard library only
"""

import argparse
import http.client
import os
import sqlite3
import subprocess
import sys
import time
import urllib.parse

DEFAULT_DEVICE = "windows-stage"
DEFAULT_INTEGRATION = "oauth-chatgpt"
APPROVED_GUI_PLUGINS = ("windows_gui_read", "windows_gui_input")


def read_admin_password(data_dir):
    pw_path = os.path.join(data_dir, "admin-password")
    with open(pw_path, "r") as f:
        pw = f.read().strip()
    if not pw:
        raise RuntimeError("admin-password file is empty")
    return pw


def dashboard_post(port, path, form_data, pw):
    origin = "http" + "://127.0.0.1:" + str(port)
    host = "127.0.0.1:" + str(port)
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request(
            "POST",
            "/login",
            body=urllib.parse.urlencode({"user": "admin", "password": pw}),
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Origin": origin,
                "Host": host,
            },
        )
        r = conn.getresponse()
        r.read()
        cookies = [
            v.split(";", 1)[0]
            for k, v in r.getheaders()
            if k.lower() == "set-cookie"
        ]
        if r.status not in (200, 303) or not cookies:
            raise RuntimeError("dashboard login failed (status={})".format(r.status))
        ck = "; ".join(cookies)

        conn.request(
            "POST",
            path,
            body=urllib.parse.urlencode(form_data),
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Origin": origin,
                "Host": host,
                "Cookie": ck,
            },
        )
        r2 = conn.getresponse()
        r2.read()
        loc = r2.getheader("Location", "")

        conn.request(
            "POST",
            "/logout",
            body="",
            headers={"Origin": origin, "Host": host, "Cookie": ck},
        )
        conn.getresponse().read()
        return r2.status, loc
    finally:
        conn.close()


def run_ctl(server_bin, pw, subcmd):
    env = os.environ.copy()
    env["SMH_ADMIN_PASSWORD"] = pw
    return subprocess.check_output(
        [server_bin, "ctl", subcmd], env=env, universal_newlines=True
    ).strip()


def print_status(db_path, server_bin, pw):
    conn = sqlite3.connect(db_path)
    try:
        cur = conn.cursor()
        paired = [r[0] for r in cur.execute("SELECT name FROM paired ORDER BY name").fetchall()]
        acls = cur.execute(
            "SELECT name, allowed_devices, allowed_plugins, allowed_agents "
            "FROM integration_acls ORDER BY name"
        ).fetchall()
        dp = cur.execute(
            "SELECT device, plugin, enabled FROM device_plugins ORDER BY device, plugin"
        ).fetchall()
    finally:
        conn.close()

    print("PAIRED:", paired)
    print("INTEGRATION_ACLS:", acls)
    print("DEVICE_PLUGINS:", dp)
    if server_bin and os.path.isfile(server_bin):
        print("CTL_NODES:", run_ctl(server_bin, pw, "nodes"))
        print("CTL_PLUGINS:", run_ctl(server_bin, pw, "plugins"))


def cmd_setup(args):
    db_path = os.path.join(args.data_dir, "smh.sqlite3")
    pw = read_admin_password(args.data_dir)
    plugins_csv = ",".join(APPROVED_GUI_PLUGINS)

    conn = sqlite3.connect(db_path)
    try:
        cur = conn.cursor()
        paired = [r[0] for r in cur.execute("SELECT name FROM paired").fetchall()]
        cur.execute(
            "UPDATE integration_acls SET allowed_devices=?, allowed_plugins=? WHERE name=?",
            (args.device, plugins_csv, args.integration),
        )
        if cur.rowcount != 1:
            raise RuntimeError(
                "integration '{}' not found in integration_acls".format(args.integration)
            )
        for plug in APPROVED_GUI_PLUGINS:
            cur.execute(
                "INSERT OR REPLACE INTO device_plugins(device, plugin, enabled) VALUES (?, ?, 1)",
                (args.device, plug),
            )
        conn.commit()
    finally:
        conn.close()

    if args.device in paired:
        print("PAIRING: '{}' already paired (reusing persistent identity).".format(args.device))
    elif args.pair_code:
        code = args.pair_code.strip().upper()
        if len(code) != 10 or not all(c in "0123456789ABCDEF" for c in code):
            raise RuntimeError("pair code must be 10 hex characters")
        status, loc = dashboard_post(args.dashboard_port, "/approve", {"code": code}, pw)
        if status != 303 or "err=" in loc:
            raise RuntimeError("pairing approval failed (status={})".format(status))
        print("PAIRING: approved one-time pairing for '{}'.".format(args.device))
        time.sleep(2.0)
    else:
        print(
            "PAIRING: '{}' is not paired yet. Start local launcher once and re-run with --pair-code <10-hex>.".format(
                args.device
            )
        )

    print_status(db_path, args.server_bin, pw)


def cmd_teardown(args):
    db_path = os.path.join(args.data_dir, "smh.sqlite3")
    pw = read_admin_password(args.data_dir)

    conn = sqlite3.connect(db_path)
    try:
        cur = conn.cursor()
        cur.execute(
            "UPDATE integration_acls SET allowed_devices='no-device', allowed_plugins='sysinfo' WHERE name=?",
            (args.integration,),
        )
        cur.execute(
            "UPDATE device_plugins SET enabled=0 WHERE device=?",
            (args.device,),
        )
        conn.commit()
    finally:
        conn.close()

    if args.revoke:
        status, _ = dashboard_post(
            args.dashboard_port, "/revoke", {"code": args.device}, pw
        )
        print("REVOKE: '{}' revoke status={}.".format(args.device, status))
    else:
        print(
            "TEARDOWN: ACL reset to no-device/sysinfo and GUI plugins disabled (paired identity kept; pass --revoke to unpair)."
        )

    print_status(db_path, args.server_bin, pw)


def cmd_status(args):
    db_path = os.path.join(args.data_dir, "smh.sqlite3")
    pw = read_admin_password(args.data_dir)
    print_status(db_path, args.server_bin, pw)


def main():
    p = argparse.ArgumentParser(description="DEV-ONLY SMH staging hub setup/status/teardown helper")
    sub = p.add_subparsers(dest="cmd")
    sub.required = True

    def add_common(sp):
        sp.add_argument("--data-dir", required=True, help="Staging data directory containing smh.sqlite3 and admin-password")
        sp.add_argument("--server-bin", default="", help="Optional path to smh-server binary for ctl checks")
        sp.add_argument("--dashboard-port", type=int, default=8787, help="Local loopback dashboard port (default: 8787)")
        sp.add_argument("--device", default=DEFAULT_DEVICE, help="Staging device ID (default: windows-stage)")
        sp.add_argument("--integration", default=DEFAULT_INTEGRATION, help="Integration name (default: oauth-chatgpt)")

    sp_setup = sub.add_parser("setup", help="Configure narrow staging GUI ACL, enable GUI plugins, and optionally approve one-time pair code")
    add_common(sp_setup)
    sp_setup.add_argument("--pair-code", default="", help="One-time 10-hex pairing code (only needed when device is not yet paired)")
    sp_setup.set_defaults(func=cmd_setup)

    sp_status = sub.add_parser("status", help="Inspect staging paired devices, ACLs, plugin toggles, and online nodes")
    add_common(sp_status)
    sp_status.set_defaults(func=cmd_status)

    sp_down = sub.add_parser("teardown", help="Reset integration ACL to no-device/sysinfo and disable GUI plugins (optionally --revoke)")
    add_common(sp_down)
    sp_down.add_argument("--revoke", action="store_true", help="Also revoke the paired device identity on the hub")
    sp_down.set_defaults(func=cmd_teardown)

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
