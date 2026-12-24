# Per-Integration ACLs and Audit Log

## Problem

Previously, every AI integration bearer token in `integrations` had identical access to all paired devices and all enabled plugins on the hub. Operators also lacked a persistent, inspectable trail of pairing approvals, token/ACL changes, plugin toggles, and MCP tool calls or denials.

## Design Decisions

1. **Additive SQLite ACL table (`integration_acls`)**
   - Stored separately from `integrations(name, token_hash)` so existing databases upgrade seamlessly without migrations or token re-issuance.
   - Empty string or `*` means wildcard access (preserving backwards compatibility). Comma-separated device IDs and plugin names (`files`, `sysinfo`) restrict the integration to only those devices and plugins.
   - Invalid device IDs or unknown plugin names are rejected with HTTP `400` so typos never silently degrade to wildcard access.
2. **Three-Layer Effective Permission Model**
   - A tool invocation succeeds only if all three layers permit it:
     1. **Integration ACL** (`integration_acls`): integration is allowed to access the target device and plugin.
     2. **Hub Device Policy** (`device_plugins`): plugin is enabled for the device by the hub admin.
     3. **Device-Local Policy** (`--disable-plugin` / `--allow-dir`): non-overridable restriction enforced on the client.
   - `list_devices` also filters its output to only devices permitted by the calling integration's ACL.
   - `POST /tokens/acl` updates an integration's scope live without rotating its bearer token.
3. **Bounded SQLite Audit Log (`audit_log`)**
   - Captures admin actions (`device_approve`, `device_deny`, `device_revoke`, `token_create`, `token_acl_update`, `token_revoke`, `plugin_toggle`) and MCP tool calls (`list_devices`, `list_files`, `device_info`, `list_plugins`) with `actor`, `action`, `target`, `outcome`, and bounded `detail`.
   - Automatically pruned to the latest 200 entries so SQLite growth stays strictly bounded for personal hubs.
   - Exposed in the signed-in dashboard HTML table and via `GET /audit` (JSON, requires admin session cookie; returns `403` otherwise).

## Verification

Run `scripts/acl-audit.py` in both Tokio and threaded modes:

```powershell
python scripts/acl-audit.py
python scripts/acl-audit.py --threaded
```

## Reasons to Revisit

- Add per-(integration, device, plugin) matrix rules if an operator needs one integration to read `files` on device A and only `sysinfo` on device B.
- Add log export/rotation or external syslog sink if audit retention beyond 200 events is needed.
