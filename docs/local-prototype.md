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

The prototype binds and connects only to loopback addresses. It has no authentication, encryption, remote execution, plugin runtime, or hosting integration. It is intended for local development only. Network-facing functionality will need its own design and tests.

## Windows smoke test

With both executables built in debug mode, run:

```powershell
.\scripts\smoke-local.ps1
```

The script starts the server on an available loopback port, runs the client, verifies the acknowledgement and both exit codes, and shuts down the test server. The initial Windows validation passed the workspace build, formatting check, Clippy, all five unit tests and the executable greeting exchange.

## Named sessions

Run the default server and then run this command in another terminal.

~~~sh
cargo run -p smh-client -- 127.0.0.1:7878 office
~~~

Use a distinct ID of 1-32 ASCII letters, digits, underscores or hyphens per device. The client sends DEVICE followed by the ID padded with zero bytes to 32 bytes, waits for OK and pings every ten seconds. Ctrl+C stops the client. Restart with the same ID to reconnect manually. The server reports new, offline and returning devices and rejects duplicate active IDs by closing the connection. IDs are self-declared and unauthenticated. The in-memory registry retains up to 4096 names until restart. Anonymous greetings remain available for the smoke test and benchmark. Named sessions require continuous server mode.
