# Remote MCP and Cloud AI Deployment (Milestone 4)

SMH exposes remote AI integrations over **MCP Streamable HTTP** (`2025-03-26` / `2025-06-18`) with application-level **OAuth 2.1 + PKCE (`S256`)** authorization, while keeping the administrative dashboard private and preserving existing TLS 1.3 and WSS (`--transport ws`) device connectivity.

## Architecture and Route Separation

SMH runs three distinct listeners with strict trust boundaries:

1. **Device Listener (`<bind>`, e.g., `0.0.0.0:443` or `127.0.0.1:7878`)**
   - Handles device pairing and multiplexed JSON-RPC over raw TLS 1.3 or WSS (`--transport ws`) with `SMH tls v1` leaf-certificate channel binding.
   - Unchanged by Milestone 4.
2. **Private Administrative Dashboard (`127.0.0.1:8787`, enabled via `--dashboard`)**
   - Bound to loopback by default. Never exposed through the public reverse proxy.
   - Serves `/`, `/login`, `/approve`, `/plugins/*`, `/tokens/create`, `/tokens/acl`, `/tokens/revoke`, and `/audit`.
   - Manages both static `smh_...` integration tokens and OAuth-issued `smh_at_...` integrations in the same ACL (`integration_acls`) and revocation workflows.
3. **Public MCP & OAuth Listener (`--mcp-listen 127.0.0.1:8788`)**
   - Dedicated 8-worker bounded HTTP listener intended to sit behind a TLS-terminating reverse proxy (Caddy or Nginx).
   - Serves **only** the public MCP and OAuth routes below. All dashboard and unknown routes return `404`.

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/.well-known/oauth-protected-resource` | RFC 9728 Protected Resource Metadata |
| `GET` | `/.well-known/oauth-protected-resource/mcp` | RFC 9728 path-scoped Protected Resource Metadata |
| `GET` | `/.well-known/oauth-authorization-server` | RFC 8414 Authorization Server Metadata |
| `POST` | `/oauth/register` | RFC 7591 Dynamic Client Registration (capped at 64 clients) |
| `GET`, `POST` | `/oauth/authorize` | OAuth 2.1 Authorization Code + PKCE `S256` consent form |
| `POST` | `/oauth/token` | Authorization code exchange and refresh-token rotation |
| `POST`, `GET`, `DELETE`, `OPTIONS` | `/mcp` | MCP Streamable HTTP (`MCP-Session-Id`, JSON or SSE) |

## CLI Flags and Environment Variables

| Flag | Env Var | Default | Description |
| --- | --- | --- | --- |
| `--mcp-listen <addr>` | `SMH_MCP_LISTEN` | *(disabled)* | Bind address for the public MCP/OAuth listener (e.g., `127.0.0.1:8788`). |
| `--public-origin <origin>` | `SMH_PUBLIC_ORIGIN` | *(none)* | Canonical external origin (scheme + host, optional port, no trailing slash). Required when `--mcp-listen` is non-loopback or when behind a reverse proxy. |
| `--trust-proxy` | `SMH_TRUST_PROXY` | `false` | Trust `X-Forwarded-Host` from a loopback reverse proxy when validating `Host` against `--public-origin`. |

**Guardrails:**
- Binding `--mcp-listen` to a non-loopback address requires both `--allow-remote` and `--public-origin`.
- Requests whose `Host` (or `X-Forwarded-Host` when `--trust-proxy` is enabled) does not match `--public-origin` receive `404`.
- Requests to `/mcp` or `POST /oauth/authorize` with a mismatched `Origin` header receive `403`.

## OAuth 2.1 and MCP Streamable HTTP Flow

1. **Discovery:** An unauthenticated call to `/mcp` returns `401 Unauthorized` with `WWW-Authenticate: Bearer resource_metadata="<public-origin>/.well-known/oauth-protected-resource"`. Clients fetch RFC 9728 metadata, then RFC 8414 metadata at `/.well-known/oauth-authorization-server`.
2. **Dynamic Client Registration (RFC 7591):** Clients `POST /oauth/register` with `client_name`, HTTPS (or loopback) `redirect_uris`, and `token_endpoint_auth_method` (`none` for public PKCE clients or `client_secret_post`).
3. **Interactive Admin Consent (OAuth 2.1 + PKCE `S256`):** The user opens `/oauth/authorize` in a browser, authenticates with the hub admin credentials (rate-limited to 5 failed attempts per 60 seconds, CSRF-protected), sets the integration name (`1-32` ASCII `[A-Za-z0-9_-]`), and optionally scopes `Allowed devices` and `Allowed plugins` before approving.
4. **Token Exchange & Rotation:** `POST /oauth/token` validates PKCE `S256` in constant time, issues a 1-hour `smh_at_...` access token and a single-use `smh_rt_...` refresh token (stored SHA-256 hashed in SQLite `oauth_tokens`), and persists the consented ACL in `integration_acls`. Refreshing rotates both tokens and invalidates the previous pair.
5. **Streamable HTTP Sessions:** `POST /mcp` (`initialize`) negotiates protocol version `2025-06-18` or `2025-03-26` and returns an `MCP-Session-Id` header (bounded to 256 active sessions, 8-hour idle TTL). Notifications return `202 Accepted`, `GET /mcp` with `Accept: text/event-stream` opens an SSE stream, and `DELETE /mcp` terminates the session (`204`).
6. **Backward Compatibility & Governance:** Existing static `smh_...` integration tokens continue to work on both private and public `/mcp`. Live ACL updates (`POST /tokens/acl`) and revocations (`POST /tokens/revoke`) on the private dashboard immediately apply to both static and OAuth integrations, and every OAuth, ACL, and MCP event is recorded in `audit_log` (`GET /audit`).

## Reverse-Proxy Deployment

Keep `smh-server` bound to loopback for both the private dashboard (`127.0.0.1:8787`) and the public MCP listener (`127.0.0.1:8788`):

```bash
export SMH_ADMIN_USER="admin"
export SMH_ADMIN_PASSWORD="<strong-password>"
export SMH_PUBLIC_ORIGIN="https://mcp.example.com"  # replace with your real HTTPS origin

smh-server 0.0.0.0:443 \
  --dashboard \
  --allow-remote \
  --mcp-listen 127.0.0.1:8788 \
  --public-origin "$SMH_PUBLIC_ORIGIN" \
  --trust-proxy
```

> **Note:** Replace `https://mcp.example.com` with your actual `https` origin (no trailing slash). Never proxy `127.0.0.1:8787` to the public internet; access the admin dashboard only via SSH tunnel or private tailnet/VPN.

### Caddy (Recommended)

Caddy automatically provisions and renews TLS certificates, sets `X-Forwarded-Host` and `X-Forwarded-Proto`, and flushes SSE responses when `flush_interval -1` is configured:

```caddyfile
mcp.example.com {
    encode zstd gzip

    @public_mcp {
        path /mcp
        path /.well-known/oauth-protected-resource
        path /.well-known/oauth-protected-resource/mcp
        path /.well-known/oauth-authorization-server
        path /oauth/register
        path /oauth/authorize
        path /oauth/token
    }

    handle @public_mcp {
        reverse_proxy 127.0.0.1:8788 {
            flush_interval -1
            header_up X-Forwarded-Host {host}
            header_up X-Forwarded-Proto {scheme}
        }
    }

    handle {
        respond 404
    }
}
```

### Nginx (Compatible Alternative)

```nginx
upstream smh_mcp {
    server 127.0.0.1:8788;
    keepalive 16;
}

server {
    listen 443 ssl http2;
    server_name mcp.example.com;

    ssl_certificate     /etc/letsencrypt/live/mcp.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/mcp.example.com/privkey.pem;

    location ~ ^/(mcp|\.well-known/oauth-protected-resource(/mcp)?|\.well-known/oauth-authorization-server|oauth/(register|authorize|token))$ {
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
        proxy_pass $scheme_upstream; # set to plain HTTP upstream smh_mcp
    }

    location / {
        return 404;
    }
}
```

*(In Nginx, set `proxy_pass` directly to the plain-HTTP `smh_mcp` upstream on `127.0.0.1:8788`.)*

## Local Verification and ChatGPT Acceptance Test

1. **Local E2E Verification (Tokio + Threaded):**
   - Run `python scripts/remote-mcp-oauth.py` and `python scripts/remote-mcp-oauth.py --threaded`.
   - Verifies admin route `404` isolation, `Host`/`X-Forwarded-Host`/`Origin` enforcement, `401` + `WWW-Authenticate` discovery, RFC 9728/8414/7591, OAuth 2.1 Auth Code + PKCE `S256` consent, `MCP-Session-Id` Streamable HTTP (`2025-06-18`, SSE, `DELETE`), WSS device pairing, live ACL denial/expansion, refresh-token rotation, static token compatibility, live dashboard revocation, and `GET /audit`.
2. **ChatGPT Real-World Acceptance Test (After Explicit Operator Approval to Deploy):**
   - Deploy Caddy + `smh-server` on an approved HTTPS domain without exposing `127.0.0.1:8787`.
   - In ChatGPT (Developer Mode / Custom MCP Connector), add `<public-origin>/mcp` with OAuth authentication.
   - Complete the SMH consent page with a scoped device/plugin ACL, verify `list_devices` and an allowed tool (`device_info`), confirm a non-allowed plugin is denied, and verify revocation from the private dashboard immediately blocks further ChatGPT tool calls.
   - Any other standards-compliant MCP client (Claude, Cursor, VS Code, custom MCP SDKs) works through the exact same `/mcp` and `/.well-known/*` endpoints without provider-specific coupling.

## Future Plugin Architecture Decision (Deferred)

External plugin hosting is deferred until Milestone 4 is complete. The selected architecture is **out-of-process JSON-RPC over stdio**, fronted by a runtime trait/abstraction in `smh-client` so a **WASM** runtime can be added later without changing hub-to-client protocol messages or ACL/synchronization semantics.
