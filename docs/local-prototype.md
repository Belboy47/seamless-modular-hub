# Local connectivity prototype

This is a small experiment with two Rust executables and independently versioned packages. The server uses Tokio by default. TCP and the greeting format used here are provisional; future experiments may use a different transport or message format.

## Build and test

From the repository root with a stable Rust toolchain installed:

```sh
cargo build --workspace
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Start the server in one terminal:

```sh
cargo run -p smh-server -- 127.0.0.1:7878
```

Run the client in another terminal:

```sh
cargo run -p smh-client -- 127.0.0.1:7878
```

The client sends a fixed greeting, receives an acknowledgement, and disconnects. The server supports concurrent connections. After HELLO and OK, persistent clients can send PING and receive PONG (each frame ends with LF). Send a ping within 60 seconds to keep the session open. See the [threaded comparison](comparison.md) for measurements and reproduction steps. Use Ctrl+C to stop the server. Add `--once` after the server address to exit after one connection.

The prototype binds and connects only to loopback addresses. Dashboard mode encrypts the device channel with TLS 1.3, pins the hub certificate fingerprint, and authenticates named clients. The local web dashboard itself remains loopback HTTP, and remote execution, plugin runtime and hosting integration are not yet implemented. It is intended for local development only. Network-facing functionality will need its own design and tests.

## Windows smoke test

With both executables built in debug mode, run:

```powershell
.\scripts\smoke-local.ps1
```

The script starts the server on an available loopback port, runs the client, verifies the acknowledgement and both exit codes, and shuts down the test server. The initial Windows validation passed the workspace build, formatting check, Clippy, all five unit tests and the executable greeting exchange.

## Named sessions without --dashboard

Run the default server and then run this command in another terminal.

~~~sh
cargo run -p smh-client -- 127.0.0.1:7878 office
~~~

Use a distinct ID of 1-32 ASCII letters, digits, underscores or hyphens per device. The client sends DEVICE followed by the ID padded with zero bytes to 32 bytes, waits for OK and pings every ten seconds. Ctrl+C stops the client. After a network interruption the running client reconnects automatically using the same ID. The server reports new, offline and returning devices and rejects duplicate active IDs with a NO response followed by disconnect. IDs are self-declared and unauthenticated. The in-memory registry retains up to 4096 names until restart. Anonymous greetings remain available for the smoke test and benchmark. Named sessions require continuous server mode.

## Recovery

Named clients retry temporary network errors even if the hub is unavailable at startup. The initial delay is 0.5-1 second. Each consecutive failure doubles that window up to 16-32 seconds. Random variation spreads out retries across devices. A successful PONG resets the delay. Connection attempts and socket I/O have their own five-second timeouts. The anonymous smoke client still makes one attempt.

Invalid input, unexpected replies and explicit registration refusal stop the client. If a previous session still occupies an ID, wait for the hub to detect its disconnect before restarting the client. Restarting the hub clears the registry. Reconnecting establishes a fresh session.

After cargo build, run python scripts/reconnect.py from the workspace root to test duplicate rejection and hub restarts in both modes.

## Local device dashboard

Set SMH_ADMIN_PASSWORD in the server environment (at least 15 non-padding characters, up to 512 bytes). SMH_ADMIN_USER defaults to admin. The dashboard refuses to start without a valid password. No registration or credential database is required. Keep the password out of source control and shell history.

For a temporary PowerShell session, build first and enter the password in the masked prompt. Use a fresh shell.

```powershell
cargo build --locked
$credential = Get-Credential -UserName admin -Message 'Choose the local SMH dashboard password'
try {
    $env:SMH_ADMIN_USER = $credential.UserName
    $env:SMH_ADMIN_PASSWORD = $credential.GetNetworkCredential().Password
    .\target\debug\smh-server.exe --dashboard
} finally {
    Remove-Item Env:SMH_ADMIN_PASSWORD, Env:SMH_ADMIN_USER -ErrorAction SilentlyContinue
    Remove-Variable credential
}
```

One browser session is active at a time. Sign-in replaces the previous session. Logout, restart or eight hours invalidate it. Five failed attempts in a rolling minute temporarily block sign-in. The HTTP dashboard is for trusted loopback development only. Do not expose it through a proxy. Dashboard mode requires pairing. The standalone benchmark mode is unauthenticated.

Visit http://127.0.0.1:8787/ on the same machine. In another terminal run `cargo run -p smh-client -- 127.0.0.1:7878 office`. The view refreshes every five seconds. Stop both with Ctrl+C.

Dashboard mode saves up to 4096 distinct device names in smh.sqlite3 in the server working directory. Start from the same directory to reuse history. All devices start offline. The database also stores approved device public keys. Existing names alone never grant access. Without --dashboard the registry remains in memory. The dashboard requires continuous server mode.

Run `python scripts/dashboard.py` after cargo build with port 8787 free to verify the view and restart behavior using a temporary database.

## Pair a device locally

1. Run the dashboard server as above. The server prints `HUB_FINGERPRINT <sha256-hex>` and displays the same SHA-256 fingerprint on the dashboard footer. In a second terminal run `cargo run -p smh-client -- 127.0.0.1:7878 office --hub-fingerprint <sha256-hex>` (or set `SMH_HUB_FINGERPRINT`).
2. The client establishes a TLS 1.3 connection, verifies the hub certificate against the supplied SHA-256 fingerprint, pins it locally under `SMH_KEY_DIR` as `<addr-hex>.hub`, and binds its Ed25519 challenge signature to that hub fingerprint.
3. Open the link printed by the client on this computer or choose **Pair a device** and type the ten-character code. Sign in if prompted. Check the device name and code against the client before approving. Opening the link alone grants no access.
4. Approve or deny within five minutes. Pending requests require a live client and expire on hub restart. The client polls once per second. A denied request stops the client.
5. Restart the client with the same address and name (without needing `--hub-fingerprint` again). It loads the pinned hub fingerprint, verifies the hub TLS certificate on every reconnect, and signs a fresh channel-bound challenge. If the hub certificate changes or a conflicting fingerprint is passed, the client refuses to connect. Use **Revoke** to forget the device public key and terminate access. A retrying client may request pairing again; it needs fresh approval.

The hub generates and stores a persistent self-signed Ed25519 TLS certificate and private key in `smh.sqlite3` (`hub_identity` table). The client stores its raw Ed25519 private seed (`.key`) and pinned hub fingerprint (`.hub`) under `%LOCALAPPDATA%\.smh\keys` on Windows or `~/.smh/keys` on Unix (`SMH_KEY_DIR` overrides that directory). Protect the directory and never commit or share key files. Key filenames depend on the hub address, port and device name. If a device key is lost, revoke the old entry before pairing the replacement. Adding a device with an already paired name and a different key is rejected.

Dashboard mode encrypts the device channel with TLS 1.3 and mutually authenticates both hub (pinned certificate fingerprint) and device (channel-bound Ed25519 proof). The local HTTP dashboard remains loopback-only. Running without `--dashboard` uses the older unencrypted benchmark protocol and does not enforce approval.

Run `python scripts/dashboard.py` and `python scripts/dashboard.py --threaded` separately after building to exercise both implementations with temporary keys, TLS pins and databases.

## Local MCP endpoint and approved-folder file listing

In dashboard mode, the hub exposes a local JSON-RPC 2.0 MCP endpoint at `POST /mcp` on the dashboard loopback address (`127.0.0.1:8787`), protected by separate AI integration bearer tokens rather than the administrator browser session:

1. Sign in to the dashboard and create an integration token under **AI Integrations (MCP)**. The plaintext `smh_...` bearer token is shown once; only its SHA-256 hash is stored in `smh.sqlite3` (`integrations` table).
2. Start the client with `--allow-dir <path>` (or `SMH_ALLOW_DIR`) to grant read-only listing inside one approved directory. Without `--allow-dir`, file listing requests are denied on the device.
3. Call `POST /mcp` with `Authorization: Bearer <token>` and `Content-Type: application/json` using `initialize`, `tools/list`, and `tools/call` (`list_devices`, `list_files`, `device_info`, `list_plugins`).
4. Paths outside the canonical approved root (including `..` traversal or external absolute paths) are denied on the device. Revoking either the device or the integration token in the dashboard takes effect immediately.

## Plugins (Milestone 2)

Device capabilities live behind a client-side `Plugin` trait (`client/src/plugins/mod.rs`) managed by a `PluginRegistry`:

- **`files` plugin (`list_files`):** Read-only approved-folder listing with canonical root containment (`--allow-dir` / `SMH_ALLOW_DIR`).
- **`sysinfo` plugin (`device_info`):** Safe cross-platform metadata (`os`, `arch`, `family`, `hostname`, `client_uptime_secs`) added as a second distinct capability to validate the plugin interface before designing an external SDK.
- **Two-layer permission hierarchy & synchronization:** Device-local restrictions (`--disable-plugin <name>` / `SMH_DISABLE_PLUGINS`) cannot be overridden by the hub. Hub-desired settings persist in `smh.sqlite3` (`device_plugins`), synchronize automatically on connect and reconnect, and report explicit sync status (`synced:on`, `synced:off`, `local-disabled`, `sync-failed`, `pending`) in the dashboard. See `docs/architecture-refinement.md` for design rationale.

Run `python scripts/mcp.py`, `python scripts/mcp.py --threaded`, `python scripts/milestone25.py`, and `python scripts/milestone25.py --threaded` after building to verify MCP authorization, approved-folder listing, boundary denial, `sysinfo` metadata, two-layer plugin permissions, bounded concurrent request isolation, connect/reconnect state sync, and live revocation in both server modes.

## Two integrations on one device

Run `cargo build --locked`, then `python scripts/mcp.py` and `python scripts/mcp.py --threaded` separately with port 8787 free.

The test pairs one temporary device and lists an approved directory. It then creates a second integration and initializes it with its own bearer token. Both can list the same directory. Disabling the files plugin on the device blocks both integrations. After re-enabling files, revoking only the second token returns HTTP 401 on its next file request while the first token still works on the same running device.

This covers two local MCP identities with sequential requests. It does not exercise cloud provider onboarding, concurrent calls or separate plugin permissions per integration.

## Alternative transport: WebSocket-over-TLS (`--transport ws`)

`smh-server` automatically accepts both raw TLS and RFC 6455 WebSocket-over-TLS (`GET /ws HTTP/1.1` Upgrade) on the same listener in both Tokio and `--threaded` modes. Pass `--transport ws` (or `SMH_TRANSPORT=ws`) to `smh-client` to tunnel the authenticated device session inside WebSocket binary frames over TLS 1.3 (suitable for port `443` / restricted networks).

Run `python scripts/transport-compare.py` and `python scripts/transport-compare.py --threaded` to compare raw TLS vs. WSS latency, hub-restart recovery, multi-integration access, and live revocation. See `docs/transport-comparison.md` for measured results and trade-offs.
