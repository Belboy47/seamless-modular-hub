# Seamless Modular Hub (SMH)

SMH is a self-hosted Rust prototype that connects AI assistants to tools on paired computers through the Model Context Protocol (MCP). You choose which devices and plugins each integration can use. Your assistant or a human operator decides what to do. SMH checks permissions, routes the request and returns the result.

For example, you can pair a laptop once and let one integration list files in an approved folder. A second integration can use the same device with its own permissions. You can revoke either integration independently.

**Status** — The server, device client and plugins are available as source. There is no packaged release yet.

## Run the prototype

1. [Build the workspace and pair a device locally](docs/local-prototype.md). The guide starts with a loopback connection and walks through an approved-folder file listing.
2. [Set permissions and inspect the audit log](docs/access-control-and-audit.md). Check what each integration can see before granting it access.
3. For remote use, follow the [MCP and OAuth deployment guide](docs/remote-mcp-deployment.md). The public MCP listener is separate from the local administration dashboard.

## What happens if a connection drops?

If a device disconnects after receiving a request but before replying, the caller may have no way to tell whether the operation ran. The [session recovery test](server/tests/session_recovery.rs) simulates this interruption. It checks that the hub reports an unknown delivery state and does not replay the request when the device reconnects.

The [terminal plugin](plugins/terminal/README.md) also supports background jobs. Its [job lifecycle test](plugins/terminal/tests/jobs_e2e.rs) checks that retrying an identical start request with the same idempotency key returns the existing job ID. Reusing the key for a different command fails. This protection applies to job starts and does not guarantee exactly-once execution for arbitrary commands.

**Terminal access is opt-in.** The working-directory check limits where a command starts. Commands still run with the operating-system permissions of the account running the plugin.

## Windows GUI plugins

Screen inspection and input are separate permissions. Both plugins are disabled by default.

- [`windows_gui_read`](docs/windows-gui-read-plugin.md) supports window and display enumeration, bounded screenshots, accessibility inspection and OCR. Set `SMH_WINDOWS_GUI_MOCK=1` for synthetic tests.
- [`windows_gui_input`](docs/windows-gui-input-plugin.md) supports mouse and keyboard actions, clipboard operations, UI Automation and guarded batches. Set `SMH_WINDOWS_GUI_INPUT_MOCK=1` for synthetic tests. Native `SendInput` remains disabled by default.

Both plugins require local device opt-in, hub policy approval and explicit device and plugin permissions for the requesting integration. Wildcards alone cannot grant GUI access. Input also requires local operator consent and visible stop controls.

The recorded mock suites cover 12 read operations and 21 input operations. Live input still requires separate testing in an operator-supervised window.

## Development

The [roadmap](ROADMAP.md) describes the project goals. For a small performance experiment, see the [local concurrency comparison](docs/comparison.md).

## License

[MIT](LICENSE)

*Inspired by Desktop Commander MCP and Better Remote Commander (BRC).*
