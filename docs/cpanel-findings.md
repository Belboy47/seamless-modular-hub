# Shared Hosting (cPanel / CloudLinux) Compatibility Findings

Recorded: 2026-12-24 from live probes on two CloudLinux EL8 cPanel hosts (`cpanel-host` and `cpanel-new`) and an Ubuntu 22.04 VPS (`reality-test`).

## Environment observed

- **OS & libc:** CloudLinux 8 (`4.18.0-553.*.lve.*.el8.x86_64`), GNU libc `2.28` on both cPanel hosts.
- **Toolchains:** No `cargo` or `rustc` on either host; `cpanel-new` also lacks `gcc`. Python 3, Git, and Node.js 24 (`lsnode`) are available.
- **Process model:** Web apps run under LiteSpeed `lsnode` inside CloudLinux CageFS/LVE. Idle `lsnode` workers recycle (observed fresh `lsnode` PID start on `cpanel-new`), which drops in-memory device registries unless state is externalized or kept warm.

## Network probes (2026-12-24)

1. **Inbound raw TCP on arbitrary port (`17878`):** `cpanel-new` bound `0.0.0.0:17878` locally, but an external TCP connection from `reality-test` timed out after `4009.4 ms`. The shared-host firewall blocks inbound raw TCP on non-standard ports.
2. **Outbound raw TCP on arbitrary port (`17878`):** With `reality-test` listening on `0.0.0.0:17878`, an outbound TCP connection from `cpanel-new` failed with `ConnectionRefusedError` (`Errno 111`) in `1078.5 ms`. Outbound connections to non-standard TCP ports are filtered by the host firewall, whereas outbound HTTPS (`443`) succeeds.

## Architectural implications for SMH

1. **Hub placement:** Running the raw TLS-over-TCP SMH hub on an arbitrary port (such as `7878`) requires a VPS or host where that port is open, not standard cPanel shared hosting.
2. **Port 443 / HTTPS-compatible transport:** For SMH clients on cPanel to reach a hub (or for a hub to run behind LiteSpeed/reverse proxies), the hub must support listening on port `443` (TLS or WebSocket/HTTPS over `443`).
3. **Static Linux binaries:** Prebuilt Linux releases targeting cPanel must either link statically with musl (`x86_64-unknown-linux-musl`) or build against `glibc <= 2.28`, because shared hosts lack Rust toolchains and run older EL8 glibc.
4. **Remote opt-in added:** `smh-server` now accepts `--allow-remote` only together with `--dashboard` (TLS 1.3 + pinned hub identity + Ed25519 auth; dashboard HTTP remains bound to `127.0.0.1:8787`), and `smh-client` allows non-loopback targets only when TLS hub verification (`--hub-fingerprint` or a saved `.hub` pin) is active.

## Live two-machine WAN verification (2026-12-24)

Verified end-to-end between Ubuntu 22.04 VPS `reality-test` (`smh-server 0.0.0.0:7878 --dashboard --allow-remote`) and `windows-pc` (`smh-client.exe` with `--hub-fingerprint` and `--allow-dir`):

- **Pairing & WAN TLS 1.3:** Client backed off through initial firewall timeout, connected once TCP `7878` was opened, pinned the hub SHA-256 identity, and completed dashboard approval.
- **MCP over WAN TLS:** Unauthenticated `POST /mcp` returned `401`; `list_devices` reported `win-live` online; `list_files` listed approved root (`312.6 ms` RTT) and nested directory, and denied both `../outside` traversal and `C:\Windows`.
- **Drop/reconnect recovery:** Killing and restarting `smh-server` reloaded the persisted hub TLS identity, paired device, and MCP token from `smh.sqlite3`; `win-live` automatically reconnected (`ONLINE win-live RETURNING`) and `list_files` succeeded immediately afterward.
- **Live revocation:** Revoking `win-live` disconnected the device and caused subsequent `list_files` calls to fail; revoking the MCP bearer token immediately returned `401`. Temporary firewall rule and test directories were cleaned up afterward.

## Live cPanel port-443 WSS + static musl verification (2026-12-24)

Verified end-to-end between Linux VPS `node-ir-test` (`smh-server 0.0.0.0:443 --dashboard --allow-remote`, static-pie `x86_64-unknown-linux-musl` binary) and CloudLinux EL8 cPanel host `cpanel-host` (`glibc 2.28`, static-pie `x86_64-unknown-linux-musl` `smh-client --transport ws`):

- **Firewall contrast confirmed:** Outbound TCP `7878` from `cpanel-host` to `node-ir-test` was blocked by cPanel's egress firewall (`ConnectionRefusedError` after `1054.4 ms`), while TCP `443` reached `node-ir-test` directly (`88.6 ms`).
- **Static musl portability:** Built with `RUSTFLAGS="-C target-feature=+crt-static"` and `CC_x86_64_unknown_linux_musl=musl-gcc` (`smh-client` 2.7 MB, `smh-server` 6.4 MB, both `static-pie linked`), running directly on CloudLinux `glibc 2.28` with zero shared-library dependencies.
- **WSS pairing, ACLs, and audit over WAN port 443:** `cpanel-live` connected over TLS 1.3 + RFC 6455 `/ws`, paired via dashboard approval, served `list_files` across 5 WAN calls (`198.3–230.0 ms`, median `228.0 ms`) and `device_info`, denied path traversal (`../`), enforced per-integration plugin ACLs (`ops-sysinfo` denied `list_files`, then granted live via `POST /tokens/acl` without token rotation), and logged 15 verified audit entries (`GET /audit`). All temporary processes and directories were removed afterward.
