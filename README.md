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

## Development

We will build the server and client in Rust. Protocols, message formats, hosting integrations and plugin interfaces remain open to experimentation. See the [roadmap](ROADMAP.md).

## License

[MIT](LICENSE)

*Inspired by Desktop Commander MCP and Better Remote Commander (BRC).*
