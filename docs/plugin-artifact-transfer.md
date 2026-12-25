# Plugin Binary Artifact Transfer Contract

SMH transfers screenshot-sized and other binary plugin outputs without adding a second network transport. It reuses the existing authenticated hub-to-client JSON-RPC channel (`CALL\n` / `RESP\n`) and the stdio external plugin runtime while keeping every frame and memory buffer strictly bounded.

## Existing Transport Limits & Artifact Bounds

| Parameter | Limit | Rationale |
| --- | --- | --- |
| Hub-client RPC frame cap (`MAX_RPC_BYTES`) | `64 KiB` (`65,536` bytes) | Existing framed transport cap on both `smh-server` and `smh-client`. |
| External plugin stdout response cap (`MAX_PLUGIN_RESPONSE_BYTES`) | `256 KiB` (`262,144` bytes) | Existing bounded stdout line limit in `client/src/plugins/external.rs`. |
| Maximum single artifact (`MAX_ARTIFACT_BYTES`) | `8 MiB` (`8,388,608` bytes) | Covers typical desktop PNG/JPEG/WebP screenshots while preventing unbounded memory allocation. |
| Maximum chunk size (`MAX_ARTIFACT_CHUNK_BYTES`) | `32 KiB` (`32,768` bytes raw) | Encodes to `43,692` bytes base64 (~`44.1 KiB` total JSON envelope), fitting comfortably inside the `64 KiB` RPC frame cap. |
| Default artifact TTL (`DEFAULT_ARTIFACT_TTL_SECS`) | `300` seconds (5 min) | Configurable via `SMH_ARTIFACT_TTL_SECS` (clamped `1..=3600`); expired artifacts are pruned automatically. |
| Active artifact count cap (`MAX_ACTIVE_ARTIFACTS`) | `32` per client | Prevents unbounded handle accumulation. |
| Aggregate artifact memory cap (`MAX_TOTAL_ARTIFACT_BYTES`) | `32 MiB` per client | Bounds total client RAM across concurrent staged artifacts. |

## Security & Authorization Invariants

1. **No Arbitrary Filesystem Paths:** Plugins never return arbitrary local paths to the hub or external agents, and `read_plugin_artifact` never accepts a filesystem path.
2. **Ephemeral Staging Directory:** On each external plugin invocation, `smh-client` creates a per-call private temporary directory (`SMH_ARTIFACT_STAGING_DIR`, `0700` on Unix) wrapped in an RAII `StagingDirGuard` that unconditionally deletes the directory when the call returns.
3. **Strict Staged File Validation:** `smh-client` accepts only a plain relative filename (`[A-Za-z0-9._-]`, no leading `.`, no `..`, no path separators), verifies `symlink_metadata` is a regular non-symlink file, canonicalizes to confirm the file stays inside `SMH_ARTIFACT_STAGING_DIR`, and reads at most `MAX_ARTIFACT_BYTES + 1` bytes.
4. **No Bearer-Only Artifact IDs:** Every staged artifact is bound inside `smh-client` to `(artifact_id, plugin, requester)` where `requester` is the authenticated MCP integration name forwarded by `smh-server` (never caller-supplied).
5. **Defense-in-Depth Enforcement on Every Chunk Read:**
   - **Hub (`read_plugin_artifact`):** Enforces device ACL (`allows_device`), plugin ACL (`allows_plugin`), hub plugin policy (`desired_enabled`), validates `artifact_id` (`art_<24 lowercase hex>`), `offset`, and `max_bytes` (`1..=32768`), and writes an audit entry.
   - **Client (`read_artifact`):** Re-checks `local_enabled && hub_enabled` for the target plugin, prunes expired entries, verifies `entry.plugin == plugin && entry.owner == requester`, and returns a uniform `"artifact not found, expired, or unauthorized"` error on any mismatch or expiry.
   - **Reserved Operation:** `call_plugin_tool` rejects `op: "read_artifact"` with JSON-RPC `-32602` so callers must go through `read_plugin_artifact`.

## Protocol Flow

### 1. Plugin Stages a Binary File (Client-Local)

When an external plugin runs, `smh-client` sets `SMH_ARTIFACT_STAGING_DIR` in the child process environment. To return a binary artifact alongside JSON metadata, the plugin writes the bytes to a file inside `SMH_ARTIFACT_STAGING_DIR` and returns a small JSON stdout line containing `smh_artifact_stage`:

```json
{
  "ok": true,
  "result": {
    "width": 1920,
    "height": 1080,
    "smh_artifact_stage": {
      "file": "capture.png",
      "mime_type": "image/png"
    }
  }
}
```

### 2. Client Replaces Staging Hint with Opaque Descriptor

Before replying to the hub, `smh-client` reads and hashes the staged file, stores it in the bounded in-memory `ArtifactStore` bound to `(plugin, requester)`, removes `smh_artifact_stage`, deletes the temporary staging directory, and returns:

```json
{
  "width": 1920,
  "height": 1080,
  "artifact": {
    "artifact_id": "art_0123456789abcdef01234567",
    "plugin": "windows_gui",
    "mime_type": "image/png",
    "total_bytes": 102400,
    "sha256": "<64-hex-sha256>",
    "max_chunk_bytes": 32768,
    "expires_at": 1798185600
  }
}
```

### 3. Caller Reads Chunks via `read_plugin_artifact`

The authenticated MCP integration loops `read_plugin_artifact` starting at `offset = 0` until `eof == true`:

```json
{
  "device": "windows-pc",
  "plugin": "windows_gui",
  "artifact_id": "art_0123456789abcdef01234567",
  "offset": 0,
  "max_bytes": 32768
}
```

Each response returns:

```json
{
  "artifact_id": "art_0123456789abcdef01234567",
  "plugin": "windows_gui",
  "mime_type": "image/png",
  "offset": 0,
  "chunk_bytes": 32768,
  "next_offset": 32768,
  "total_bytes": 102400,
  "eof": false,
  "chunk_sha256": "<64-hex-sha256-of-chunk>",
  "artifact_sha256": "<64-hex-sha256-of-full-artifact>",
  "expires_at": 1798185600,
  "data_base64": "..."
}
```

Callers decode `data_base64`, optionally verify each chunk against `chunk_sha256`, advance `offset = next_offset` until `eof == true`, and verify the reassembled bytes against `artifact_sha256`.

## How a Future Windows GUI Screenshot Plugin Uses This

1. Register an external plugin manifest (e.g. `id: "windows_gui"`, `operations: ["capture_screen", "list_windows", ...]`) with default-deny ACLs (integrations must be explicitly granted `windows_gui` in `allowed_plugins`, and the operator enables it locally and on the hub).
2. On `capture_screen`, the plugin captures the requested monitor or window, encodes PNG/WebP/JPEG (keeping output `<= 8 MiB`), writes it to `%SMH_ARTIFACT_STAGING_DIR%\screen.png`, and prints the small JSON response with display/window dimensions plus `"smh_artifact_stage": {"file": "screen.png", "mime_type": "image/png"}`.
3. `smh-client` automatically stages the image, wipes the temp directory, and returns the compact `artifact` descriptor over the existing `64 KiB` RPC channel.
4. The requesting agent calls `read_plugin_artifact` in `32 KiB` chunks to retrieve and verify the screenshot bytes without exposing any local filesystem path or bypassing plugin ACLs.
