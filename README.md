# Seamless Modular Hub (SMH)

Connect your devices to the AI assistants you choose. Decide what each assistant can access and which tools it can use.

SMH is an early-stage Rust project. The initial Rust workspace contains a localhost server-client connectivity prototype. There is no installable release yet.

## What we want to make easy

- Pair a device once and see whether it is reachable.
- Choose an AI assistant without setting up every device again.
- Give an assistant access to a project folder while keeping the rest of the device private.
- Add capabilities through plugins and remove them when they are no longer needed.

A useful first experience would be connecting a laptop, asking an assistant to list files in one approved folder, and then revoking access from the laptop.

## Trying the prototype

The server and client can exchange a greeting on the same machine. See [local prototype](docs/local-prototype.md) for build, test and run instructions.

## Windows GUI Plugins (Default-Disabled, Opt-In)

SMH includes two separately consented external Windows GUI plugins:

- [`windows_gui_read`](docs/windows-gui-read-plugin.md): 12 read-only operations (display/window enumeration, bounded capture, MCP image materialization, UIA/element inspection, and OCR). Use `SMH_WINDOWS_GUI_MOCK=1` for synthetic mock testing.
- [`windows_gui_input`](docs/windows-gui-input-plugin.md): 21 operations for separately consented mouse/keyboard, desktop-scoped clipboard, UIA pattern actions, and `guarded_batch`. Use `SMH_WINDOWS_GUI_INPUT_MOCK=1` for synthetic mock testing; live native `SendInput` remains gated off by default.

Authorization defaults to deny with no wildcard ACL bypass: **3 layers** for `windows_gui_read` (local device opt-in, hub plugin policy, explicit integration/OAuth device+plugin ACL) and **4 layers** for `windows_gui_input` (adding local operator session consent & visible stop controls). Current verification covers optimized mock E2E suites only (`12/12` read ops, `21/21` input ops); live native benign-window acceptance remains pending operator supervision.

## Development

We will build the server and client in Rust. Protocols, message formats, hosting integrations and plugin interfaces remain open to experimentation. See the [roadmap](ROADMAP.md).

## License

[MIT](LICENSE)

*Inspired by Desktop Commander MCP and Better Remote Commander (BRC).*
