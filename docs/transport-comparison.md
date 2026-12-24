# Milestone 3 — Transport Choice & Comparison (Raw TLS vs. WebSocket-over-TLS)

Recorded: 2026-12-24. Following the decision format in `ROADMAP.md` (problem, alternatives, evidence, and reasons to revisit).

## Problem

Live probes on CloudLinux EL8 cPanel shared hosting (`docs/cpanel-findings.md`) showed that arbitrary raw TCP ports (such as `7878` / `17878`) are blocked both inbound (`TimeoutError` at `4009.4 ms`) and outbound (`ConnectionRefusedError` at `1078.5 ms`), whereas outbound HTTPS on port `443` succeeds. SMH needs a second, HTTPS/proxy-compatible transport that can run over port `443` without duplicating authentication, pairing, or plugin protocols.

## Decision

Added an RFC 6455 WebSocket-over-TLS (`wss://`) transport (`--transport ws` / `SMH_TRANSPORT=ws` on `smh-client`, implemented in `client/src/ws.rs` and `server/src/ws.rs` with zero extra external crates):

- **Single-port auto-detection:** `smh-server` inspects the first 6 bytes after the TLS 1.3 handshake in both Tokio (`dispatch_async`) and `--threaded` (`dispatch_blocking`) modes. Connections starting with `GET /w` complete an RFC 6455 `HTTP/1.1 101 Switching Protocols` upgrade on `/ws` and wrap the stream in `WsAsyncStream` / `WsBlockingStream`; all other connections use the existing raw TLS protocol.
- **Identical security & feature stack:** Both transports share pinned hub SHA-256 verification (`--hub-fingerprint` / `.hub`), channel-bound Ed25519 device proofs (`SMH tls v1`), 10-second heartbeats, ID-correlated `CALL`/`RESP` multiplexing, two-layer plugin permissions, and live revocation.
- **Second AI assistant without re-pairing:** Multiple independent AI integration bearer tokens (`POST /tokens/create`) can access the same paired device over either transport simultaneously and be revoked independently (`scripts/mcp.py`, `scripts/milestone25.py`, `scripts/transport-compare.py`).

## Alternatives considered

- **Adding `tungstenite` / `tokio-tungstenite`:** Rejected for now to avoid pulling a larger HTTP/WebSocket dependency tree when SMH only needs a minimal binary-frame RFC 6455 upgrade over its existing `rustls` streams.
- **HTTP long-polling / SSE:** Rejected for the primary device channel because bidirectional WebSocket binary frames preserve the exact framed `PING`/`PONG` + `CALL`/`RESP` stream abstraction with negligible overhead.

## Measured comparison (`scripts/transport-compare.py`, 2026-12-24)

Measured on loopback with both a raw TLS device (`dev-tls`) and a WebSocket-over-TLS device (`dev-ws`) connected to the same hub, 20 `list_files` MCP calls each, followed by a full hub kill+restart recovery test and live revocation:

| Metric | Raw TLS (Tokio) | WSS `--transport ws` (Tokio) | Raw TLS (`--threaded`) | WSS `--transport ws` (`--threaded`) |
| --- | --- | --- | --- | --- |
| Setup effort | Default (`--hub-fingerprint`) | One extra flag (`--transport ws`); same hub port & cert | Default | One extra flag (`--transport ws`) |
| Median `list_files` RTT | `1.42 ms` | `1.39 ms` | `108.51 ms` | `108.51 ms` |
| p95 `list_files` RTT | `1.70 ms` | `1.59 ms` | `108.63 ms` | `109.07 ms` |
| Hub-restart recovery | `974.7 ms` | `974.7 ms` | `676.0 ms` | `676.0 ms` |
| Proxy / port-443 compatibility | Raw TCP only (blocked on cPanel) | Standard HTTP/1.1 Upgrade (`GET /ws`) over TLS | Raw TCP only | Standard HTTP/1.1 Upgrade (`GET /ws`) over TLS |

Key takeaway: RFC 6455 WebSocket framing over TLS 1.3 adds **zero measurable latency or recovery overhead** compared to raw TLS while enabling standard port-443 / HTTPS reverse-proxy traversal. The ~108 ms difference between Tokio and `--threaded` reflects the 100 ms blocking poll timeout in `handle_client_io`, confirming Tokio as the right default runtime.

## Reasons to revisit

- If a reverse proxy or CDN terminates TLS in front of `smh-server` (instead of TLS passthrough), the client will need a standard WebPKI CA verification mode alongside or in place of self-signed hub certificate pinning.
- If a network blocks WebSocket upgrades entirely (allowing only stateless HTTP `POST`), an HTTP/2 or chunked-HTTPS fallback transport can be added behind the same `--transport` flag.
