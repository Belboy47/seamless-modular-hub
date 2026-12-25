use super::DB;
use rusqlite::{params, Connection};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io;
use subtle::ConstantTimeEq;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntegrationInfo {
    pub name: String,
    pub allowed_devices: Vec<String>,
    pub allowed_plugins: Vec<String>,
    /// Explicit agent IDs this integration is authorized to act on behalf of.
    /// Empty means NO agents are allowed (default-deny). `"*"` explicitly grants all agents.
    pub allowed_agents: Vec<String>,
}

impl IntegrationInfo {
    pub fn allows_device(&self, device: &str) -> bool {
        self.allowed_devices.is_empty() || self.allowed_devices.iter().any(|d| d == device)
    }

    pub fn allows_plugin(&self, plugin: &str) -> bool {
        self.allowed_plugins.is_empty() || self.allowed_plugins.iter().any(|p| p == plugin)
    }

    /// Default-deny agent authorization: an integration must be explicitly granted
    /// either the specific `agent_id` or an explicit `"*"` wildcard.
    pub fn allows_agent(&self, agent_id: &str) -> bool {
        self.allowed_agents
            .iter()
            .any(|a| a == "*" || a == agent_id)
    }

    pub fn allows_all_agents(&self) -> bool {
        self.allowed_agents.iter().any(|a| a == "*")
    }

    pub fn devices_csv(&self) -> String {
        if self.allowed_devices.is_empty() {
            "*".into()
        } else {
            self.allowed_devices.join(",")
        }
    }

    pub fn plugins_csv(&self) -> String {
        if self.allowed_plugins.is_empty() {
            "*".into()
        } else {
            self.allowed_plugins.join(",")
        }
    }

    pub fn agents_csv(&self) -> String {
        self.allowed_agents.join(",")
    }
}

pub fn parse_device_acl(raw: &str) -> Option<Vec<String>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    for part in trimmed.split(',') {
        let item = part.trim();
        if !crate::valid_id(item) {
            return None;
        }
        if !out.iter().any(|x| x == item) {
            out.push(item.to_string());
        }
        if out.len() > 64 {
            return None;
        }
    }
    Some(out)
}

pub fn parse_plugin_acl(raw: &str) -> Option<Vec<String>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    for part in trimmed.split(',') {
        let item = part.trim();
        if !super::plugins::is_valid_plugin(item) {
            return None;
        }
        if !out.iter().any(|x| x == item) {
            out.push(item.to_string());
        }
    }
    Some(out)
}

pub fn parse_agent_acl(raw: &str) -> Option<Vec<String>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Some(Vec::new());
    }
    if trimmed == "*" {
        return Some(vec!["*".into()]);
    }
    let mut out = Vec::new();
    for part in trimmed.split(',') {
        let item = part.trim();
        if item == "*" {
            return Some(vec!["*".into()]);
        }
        if !super::agents::valid_agent_id(item) {
            return None;
        }
        if !out.iter().any(|x| x == item) {
            out.push(item.to_string());
        }
        if out.len() > 64 {
            return None;
        }
    }
    Some(out)
}

pub fn init(db: &Connection) -> io::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS integrations(name TEXT PRIMARY KEY NOT NULL, token_hash BLOB NOT NULL);
         CREATE TABLE IF NOT EXISTS integration_acls(
             name TEXT PRIMARY KEY NOT NULL,
             allowed_devices TEXT NOT NULL DEFAULT '',
             allowed_plugins TEXT NOT NULL DEFAULT '',
             allowed_agents TEXT NOT NULL DEFAULT ''
         )",
    )
    .map_err(io::Error::other)?;
    let _ = db.execute(
        "ALTER TABLE integration_acls ADD COLUMN allowed_agents TEXT NOT NULL DEFAULT ''",
        [],
    );
    Ok(())
}

pub(crate) fn load_acl_in_db(
    db: &Connection,
    name: &str,
) -> io::Result<(Vec<String>, Vec<String>, Vec<String>)> {
    let mut stmt = db
        .prepare(
            "SELECT allowed_devices, allowed_plugins, allowed_agents FROM integration_acls WHERE name=?1",
        )
        .map_err(io::Error::other)?;
    let mut rows = stmt.query([name]).map_err(io::Error::other)?;
    if let Some(row) = rows.next().map_err(io::Error::other)? {
        let devs: String = row.get(0).map_err(io::Error::other)?;
        let plugs: String = row.get(1).map_err(io::Error::other)?;
        let agents: String = row.get(2).map_err(io::Error::other)?;
        Ok((
            parse_device_acl(&devs).unwrap_or_default(),
            parse_plugin_acl(&plugs).unwrap_or_default(),
            parse_agent_acl(&agents).unwrap_or_default(),
        ))
    } else {
        Ok((Vec::new(), Vec::new(), Vec::new()))
    }
}

/// Checks whether `name` still has an active static or non-expired OAuth credential in `db`,
/// and returns its live `IntegrationInfo` (including current ACLs). Used for delivery-time rechecks.
pub(crate) fn load_active_integration_in_db(
    db: &Connection,
    name: &str,
) -> io::Result<Option<IntegrationInfo>> {
    let static_count: usize = db
        .query_row(
            "SELECT count(*) FROM integrations WHERE name=?1",
            [name],
            |r| r.get(0),
        )
        .map_err(io::Error::other)?;
    let now = super::metrics::now_secs();
    let oauth_count: usize = db
        .query_row(
            "SELECT count(*) FROM oauth_tokens WHERE integration_name=?1 AND expires_at > ?2",
            params![name, now],
            |r| r.get(0),
        )
        .unwrap_or(0);
    if static_count == 0 && oauth_count == 0 {
        return Ok(None);
    }
    let (allowed_devices, allowed_plugins, allowed_agents) = load_acl_in_db(db, name)?;
    Ok(Some(IntegrationInfo {
        name: name.to_string(),
        allowed_devices,
        allowed_plugins,
        allowed_agents,
    }))
}

pub fn create_token(
    name: &str,
    devices_raw: &str,
    plugins_raw: &str,
    agents_raw: &str,
) -> io::Result<Option<String>> {
    if !crate::valid_id(name) {
        return Ok(None);
    }
    let Some(devs) = parse_device_acl(devices_raw) else {
        return Ok(None);
    };
    let Some(plugs) = parse_plugin_acl(plugins_raw) else {
        return Ok(None);
    };
    let Some(agents) = parse_agent_acl(agents_raw) else {
        return Ok(None);
    };
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|_| io::Error::other("random source unavailable"))?;
    let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    let token = format!("smh_{hex}");
    let hash: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    let devs_csv = devs.join(",");
    let plugs_csv = plugs.join(",");
    let agents_csv = agents.join(",");
    {
        let db = DB.get().unwrap().lock().unwrap();
        let count: usize = db
            .query_row("SELECT count(*) FROM integrations", [], |r| r.get(0))
            .map_err(io::Error::other)?;
        if count >= 64 {
            return Ok(None);
        }
        db.execute(
            "INSERT OR REPLACE INTO integrations(name, token_hash) VALUES (?1, ?2)",
            params![name, &hash[..]],
        )
        .map_err(io::Error::other)?;
        db.execute(
            "INSERT OR REPLACE INTO integration_acls(name, allowed_devices, allowed_plugins, allowed_agents) VALUES (?1, ?2, ?3, ?4)",
            params![name, devs_csv, plugs_csv, agents_csv],
        )
        .map_err(io::Error::other)?;
    }
    let scope = format!(
        "devices={} plugins={} agents={}",
        if devs.is_empty() { "*" } else { &devs_csv },
        if plugs.is_empty() { "*" } else { &plugs_csv },
        if agents.is_empty() {
            "none"
        } else {
            &agents_csv
        }
    );
    super::audit::record("admin", "token_create", name, "ok", &scope);
    Ok(Some(token))
}

pub fn update_acl(
    name: &str,
    devices_raw: &str,
    plugins_raw: &str,
    agents_raw: Option<&str>,
) -> io::Result<Option<bool>> {
    if !crate::valid_id(name) {
        return Ok(None);
    }
    let Some(devs) = parse_device_acl(devices_raw) else {
        return Ok(None);
    };
    let Some(plugs) = parse_plugin_acl(plugins_raw) else {
        return Ok(None);
    };
    let parsed_agents = match agents_raw {
        Some(raw) => match parse_agent_acl(raw) {
            Some(a) => Some(a),
            None => return Ok(None),
        },
        None => None,
    };
    let devs_csv = devs.join(",");
    let plugs_csv = plugs.join(",");
    let (exists, final_agents_csv) = {
        let db = DB.get().unwrap().lock().unwrap();
        let static_count: usize = db
            .query_row(
                "SELECT count(*) FROM integrations WHERE name=?1",
                [name],
                |r| r.get(0),
            )
            .map_err(io::Error::other)?;
        let oauth_count: usize = db
            .query_row(
                "SELECT count(*) FROM oauth_tokens WHERE integration_name=?1",
                [name],
                |r| r.get(0),
            )
            .map_err(io::Error::other)?;
        if static_count == 0 && oauth_count == 0 {
            (false, String::new())
        } else {
            let agents_csv = match parsed_agents {
                Some(a) => a.join(","),
                None => load_acl_in_db(&db, name)?.2.join(","),
            };
            db.execute(
                "INSERT OR REPLACE INTO integration_acls(name, allowed_devices, allowed_plugins, allowed_agents) VALUES (?1, ?2, ?3, ?4)",
                params![name, devs_csv, plugs_csv, agents_csv],
            )
            .map_err(io::Error::other)?;
            (true, agents_csv)
        }
    };
    if exists {
        let scope = format!(
            "devices={} plugins={} agents={}",
            if devs.is_empty() { "*" } else { &devs_csv },
            if plugs.is_empty() { "*" } else { &plugs_csv },
            if final_agents_csv.is_empty() {
                "none"
            } else {
                &final_agents_csv
            }
        );
        super::audit::record("admin", "token_acl_update", name, "ok", &scope);
    }
    Ok(Some(exists))
}

pub fn revoke_token(name: &str) -> io::Result<bool> {
    let removed = {
        let db = DB.get().unwrap().lock().unwrap();
        let r1 = db
            .execute("DELETE FROM integrations WHERE name=?1", [name])
            .map_err(io::Error::other)?;
        let r2 = super::oauth::revoke_integration_in_db(&db, name)?;
        let _ = db.execute("DELETE FROM integration_acls WHERE name=?1", [name]);
        r1 + r2
    };
    if removed > 0 {
        super::audit::record("admin", "token_revoke", name, "ok", "integration revoked");
    }
    Ok(removed > 0)
}

pub fn list_tokens() -> io::Result<Vec<IntegrationInfo>> {
    let db = DB.get().unwrap().lock().unwrap();
    let mut stmt = db
        .prepare(
            "SELECT name FROM integrations UNION SELECT integration_name FROM oauth_tokens ORDER BY 1",
        )
        .map_err(io::Error::other)?;
    let mut names = Vec::new();
    for row in stmt
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(io::Error::other)?
    {
        names.push(row.map_err(io::Error::other)?);
    }
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        let (allowed_devices, allowed_plugins, allowed_agents) = load_acl_in_db(&db, &name)?;
        out.push(IntegrationInfo {
            name,
            allowed_devices,
            allowed_plugins,
            allowed_agents,
        });
    }
    Ok(out)
}

pub fn authenticate(auth_header: Option<&str>) -> io::Result<Option<IntegrationInfo>> {
    let Some(token) = auth_header.and_then(|v| v.strip_prefix("Bearer ")) else {
        return Ok(None);
    };
    if token.is_empty() || token.len() > 256 {
        return Ok(None);
    }
    let supplied: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    let db = DB.get().unwrap().lock().unwrap();
    let mut stmt = db
        .prepare("SELECT name, token_hash FROM integrations")
        .map_err(io::Error::other)?;
    let mut matched_name: Option<String> = None;
    for row in stmt
        .query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
        })
        .map_err(io::Error::other)?
    {
        let (name, stored) = row.map_err(io::Error::other)?;
        if stored.len() == 32 && bool::from(stored.as_slice().ct_eq(&supplied)) {
            matched_name = Some(name);
        }
    }
    if let Some(name) = matched_name {
        let (allowed_devices, allowed_plugins, allowed_agents) = load_acl_in_db(&db, &name)?;
        Ok(Some(IntegrationInfo {
            name,
            allowed_devices,
            allowed_plugins,
            allowed_agents,
        }))
    } else {
        Ok(None)
    }
}

#[derive(Deserialize)]
struct JsonRpcRequest {
    jsonrpc: String,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Deserialize)]
struct DeviceRpcReply {
    ok: bool,
    result: Option<Value>,
    error: Option<String>,
}

fn invoke_device_rpc(
    auth: &IntegrationInfo,
    id: Value,
    device: &str,
    plugin: Option<&str>,
    op: &str,
    args: Value,
) -> (u16, String) {
    if !crate::valid_id(device) {
        return err_response(id, -32602, "Invalid device ID");
    }
    if !auth.allows_device(device) {
        let msg = format!(
            "integration '{}' is not allowed to access device '{device}'",
            auth.name
        );
        super::audit::record(&auth.name, op, device, "denied", "device ACL");
        return ok_response(
            id,
            json!({
                "content": [{ "type": "text", "text": msg }],
                "isError": true
            }),
        );
    }
    if let Some(plugin_name) = plugin {
        if !auth.allows_plugin(plugin_name) {
            let msg = format!(
                "integration '{}' is not allowed to use plugin '{plugin_name}'",
                auth.name
            );
            super::audit::record(
                &auth.name,
                op,
                device,
                "denied",
                &format!("plugin ACL ({plugin_name})"),
            );
            return ok_response(
                id,
                json!({
                    "content": [{ "type": "text", "text": msg }],
                    "isError": true
                }),
            );
        }
        match super::plugins::desired_enabled(device, plugin_name) {
            Ok(true) => {}
            Ok(false) => {
                super::audit::record(
                    &auth.name,
                    op,
                    device,
                    "denied",
                    &format!("hub disabled plugin '{plugin_name}'"),
                );
                return ok_response(
                    id,
                    json!({
                        "content": [{
                            "type": "text",
                            "text": format!("plugin '{plugin_name}' is disabled by hub policy for device '{device}'")
                        }],
                        "isError": true
                    }),
                );
            }
            Err(e) => {
                super::audit::record(&auth.name, op, device, "error", &e.to_string());
                return ok_response(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": e.to_string() }],
                        "isError": true
                    }),
                );
            }
        }
    }
    match super::pair::call_device_plugin_op_for(device, plugin, Some(&auth.name), op, args) {
        Ok(raw) => match serde_json::from_slice::<DeviceRpcReply>(&raw) {
            Ok(reply) if reply.ok => {
                super::audit::record(&auth.name, op, device, "ok", "");
                ok_response(
                    id,
                    json!({
                        "content": [{
                            "type": "text",
                            "text": reply.result.unwrap_or(Value::Null).to_string()
                        }],
                        "isError": false
                    }),
                )
            }
            Ok(reply) => {
                let err_text = reply
                    .error
                    .unwrap_or_else(|| "device denied request".into());
                super::audit::record(&auth.name, op, device, "denied", &err_text);
                ok_response(
                    id,
                    json!({
                        "content": [{
                            "type": "text",
                            "text": err_text
                        }],
                        "isError": true
                    }),
                )
            }
            Err(_) => {
                super::audit::record(&auth.name, op, device, "error", "invalid device response");
                ok_response(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": "invalid response from device" }],
                        "isError": true
                    }),
                )
            }
        },
        Err(msg) => {
            super::audit::record(&auth.name, op, device, "error", &msg);
            ok_response(
                id,
                json!({
                    "content": [{ "type": "text", "text": msg }],
                    "isError": true
                }),
            )
        }
    }
}

fn ok_response(id: Value, result: Value) -> (u16, String) {
    (
        200,
        json!({ "jsonrpc": "2.0", "id": id, "result": result }).to_string(),
    )
}

fn err_response(id: Value, code: i64, message: &str) -> (u16, String) {
    (
        200,
        json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
            .to_string(),
    )
}

fn err_response_with_data(
    id: Value,
    code: i64,
    message: &str,
    data: Option<Value>,
) -> (u16, String) {
    let err = match data {
        Some(d) => json!({ "code": code, "message": message, "data": d }),
        None => json!({ "code": code, "message": message }),
    };
    (
        200,
        json!({ "jsonrpc": "2.0", "id": id, "error": err }).to_string(),
    )
}

pub fn handle_rpc(auth: &IntegrationInfo, body: &[u8]) -> (u16, String) {
    let req = match serde_json::from_slice::<JsonRpcRequest>(body) {
        Ok(r) if r.jsonrpc == "2.0" => r,
        _ => return (400, err_response(Value::Null, -32600, "Invalid Request").1),
    };
    if req.method == "notifications/initialized" {
        return (202, String::new());
    }
    let id = req.id.unwrap_or(Value::Null);
    match req.method.as_str() {
        "initialize" => {
            let negotiated = match req.params.get("protocolVersion").and_then(Value::as_str) {
                Some("2026-07-28") => "2026-07-28",
                Some("2025-11-25") => "2025-11-25",
                Some("2025-06-18") => "2025-06-18",
                _ => "2025-03-26",
            };
            ok_response(
                id,
                json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": {},
                        "events": {},
                        "extensions": {
                            "io.modelcontextprotocol/events": { "listChanged": false }
                        }
                    },
                    "serverInfo": { "name": "smh-server", "version": "0.1.0" }
                }),
            )
        }
        "server/discover" => ok_response(
            id,
            json!({
                "resultType": "complete",
                "supportedVersions": ["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"],
                "capabilities": {
                    "tools": {},
                    "events": {},
                    "extensions": {
                        "io.modelcontextprotocol/events": { "listChanged": false }
                    }
                },
                "serverInfo": { "name": "smh-server", "version": "0.1.0" }
            }),
        ),
        "events/list" => match super::mcp_events::handle_events_list(auth, &req.params) {
            Ok(res) => ok_response(id, res),
            Err((code, msg, data)) => err_response_with_data(id, code, &msg, data),
        },
        "events/subscribe" => match super::mcp_events::handle_events_subscribe(auth, &req.params) {
            Ok(res) => ok_response(id, res),
            Err((code, msg, data)) => err_response_with_data(id, code, &msg, data),
        },
        "events/unsubscribe" => {
            match super::mcp_events::handle_events_unsubscribe(auth, &req.params) {
                Ok(res) => ok_response(id, res),
                Err((code, msg, data)) => err_response_with_data(id, code, &msg, data),
            }
        }
        "tools/list" => ok_response(
            id,
            json!({
                "tools": [
                    {
                        "name": "list_devices",
                        "description": "List paired devices and whether each is currently online.",
                        "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false },
                        "inputSchema": {
                            "type": "object",
                            "properties": {},
                            "additionalProperties": false
                        }
                    },
                    {
                        "name": "list_files",
                        "description": "List files inside the approved folder on an online paired device (files plugin).",
                        "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false },
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "device": { "type": "string", "description": "Paired device ID" },
                                "path": { "type": "string", "description": "Optional path inside the approved folder" }
                            },
                            "required": ["device"],
                            "additionalProperties": false
                        }
                    },
                    {
                        "name": "device_info",
                        "description": "Read basic platform metadata and client uptime from an online paired device (sysinfo plugin).",
                        "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false },
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "device": { "type": "string", "description": "Paired device ID" }
                            },
                            "required": ["device"],
                            "additionalProperties": false
                        }
                    },
                    {
                        "name": "list_plugins",
                        "description": "List plugins and their enabled state on an online paired device.",
                        "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false },
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "device": { "type": "string", "description": "Paired device ID" }
                            },
                            "required": ["device"],
                            "additionalProperties": false
                        }
                    },
                    {
                        "name": "call_plugin_tool",
                        "description": "Invoke an operation on a built-in or external plugin installed on an online paired device, subject to device ACL, plugin ACL, and hub/local plugin policy.",
                        "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": false },
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "device": { "type": "string", "description": "Paired device ID" },
                                "plugin": { "type": "string", "description": "Target plugin ID (e.g. demo_echo, files, sysinfo)" },
                                "op": { "type": "string", "description": "Plugin operation name to invoke" },
                                "args": { "type": "object", "description": "Optional JSON arguments for the plugin operation" }
                            },
                            "required": ["device", "plugin", "op"],
                            "additionalProperties": false
                        }
                    },
                    {
                        "name": "read_plugin_artifact",
                        "description": "Read a bounded base64 chunk (max 32 KiB raw per call) of a temporary binary artifact staged by an earlier plugin call on an online paired device, bound to the requesting integration, device, and plugin.",
                        "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false },
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "device": { "type": "string", "description": "Paired device ID" },
                                "plugin": { "type": "string", "description": "Plugin ID that produced the artifact" },
                                "artifact_id": { "type": "string", "description": "Opaque artifact_id returned by the plugin call" },
                                "offset": { "type": "integer", "description": "Zero-based byte offset to read from (default 0)" },
                                "max_bytes": { "type": "integer", "description": "Maximum raw bytes to return in this chunk (1-32768, default 32768)" }
                            },
                            "required": ["device", "plugin", "artifact_id"],
                            "additionalProperties": false
                        }
                    },
                    {
                        "name": "smh_get_message",
                        "description": "Retrieve a persisted SMH agent message by its opaque message_id.",
                        "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false },
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "message_id": { "type": "string", "description": "Opaque SMH message identifier" }
                            },
                            "required": ["message_id"],
                            "additionalProperties": false
                        }
                    },
                    {
                        "name": "smh_list_inbox",
                        "description": "List pending inbox messages for an SMH agent.",
                        "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false },
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "agent_id": { "type": "string", "description": "Target SMH agent ID" },
                                "limit": { "type": "integer", "description": "Maximum messages to return (1-50)" }
                            },
                            "required": ["agent_id"],
                            "additionalProperties": false
                        }
                    },
                    {
                        "name": "smh_ack_message",
                        "description": "Acknowledge receipt of an SMH message by its opaque message_id.",
                        "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": false },
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "message_id": { "type": "string", "description": "Opaque SMH message identifier" },
                                "agent_id": { "type": "string", "description": "Recipient SMH agent ID" }
                            },
                            "required": ["message_id", "agent_id"],
                            "additionalProperties": false
                        }
                    },
                    {
                        "name": "smh_complete_message",
                        "description": "Submit a correlated result and mark an SMH message completed.",
                        "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": false },
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "message_id": { "type": "string", "description": "Opaque SMH message identifier" },
                                "agent_id": { "type": "string", "description": "Recipient SMH agent ID" },
                                "result": { "type": "object", "description": "Structured correlated result payload" }
                            },
                            "required": ["message_id", "agent_id", "result"],
                            "additionalProperties": false
                        }
                    }
                ]
            }),
        ),
        "tools/call" => {
            let name = req.params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = req
                .params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match name {
                "list_devices" => match super::pair::paired_devices() {
                    Ok(devs) => {
                        let list: Vec<Value> = devs
                            .into_iter()
                            .filter(|(d, _)| auth.allows_device(d))
                            .map(|(d, online)| json!({ "device": d, "online": online }))
                            .collect();
                        super::audit::record(
                            &auth.name,
                            "list_devices",
                            "*",
                            "ok",
                            &format!("count={}", list.len()),
                        );
                        ok_response(
                            id,
                            json!({
                                "content": [{ "type": "text", "text": Value::Array(list).to_string() }],
                                "isError": false
                            }),
                        )
                    }
                    Err(e) => {
                        super::audit::record(
                            &auth.name,
                            "list_devices",
                            "*",
                            "error",
                            &e.to_string(),
                        );
                        ok_response(
                            id,
                            json!({
                                "content": [{ "type": "text", "text": e.to_string() }],
                                "isError": true
                            }),
                        )
                    }
                },
                "list_files" => {
                    let Some(device) = args.get("device").and_then(Value::as_str) else {
                        return err_response(id, -32602, "Missing required argument: device");
                    };
                    let path = args.get("path").and_then(Value::as_str).unwrap_or("");
                    invoke_device_rpc(
                        auth,
                        id,
                        device,
                        Some("files"),
                        "list_files",
                        json!({ "path": path }),
                    )
                }
                "device_info" => {
                    let Some(device) = args.get("device").and_then(Value::as_str) else {
                        return err_response(id, -32602, "Missing required argument: device");
                    };
                    invoke_device_rpc(auth, id, device, Some("sysinfo"), "device_info", json!({}))
                }
                "list_plugins" => {
                    let Some(device) = args.get("device").and_then(Value::as_str) else {
                        return err_response(id, -32602, "Missing required argument: device");
                    };
                    invoke_device_rpc(auth, id, device, None, "list_plugins", json!({}))
                }
                "call_plugin_tool" => {
                    let Some(device) = args.get("device").and_then(Value::as_str) else {
                        return err_response(id, -32602, "Missing required argument: device");
                    };
                    let Some(plugin) = args.get("plugin").and_then(Value::as_str) else {
                        return err_response(id, -32602, "Missing required argument: plugin");
                    };
                    let Some(op) = args.get("op").and_then(Value::as_str) else {
                        return err_response(id, -32602, "Missing required argument: op");
                    };
                    if !super::plugins::is_valid_plugin(plugin) {
                        return err_response(id, -32602, "Invalid plugin ID");
                    }
                    if op.is_empty()
                        || op.len() > 64
                        || !op
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                        || matches!(
                            op,
                            "set_plugin" | "list_plugins" | "plugin_load_errors" | "read_artifact"
                        )
                    {
                        return err_response(id, -32602, "Invalid or reserved plugin operation");
                    }
                    let op_args = args.get("args").cloned().unwrap_or_else(|| json!({}));
                    if !op_args.is_object() {
                        return err_response(id, -32602, "Argument 'args' must be a JSON object");
                    }
                    invoke_device_rpc(auth, id, device, Some(plugin), op, op_args)
                }
                "read_plugin_artifact" => {
                    let Some(device) = args.get("device").and_then(Value::as_str) else {
                        return err_response(id, -32602, "Missing required argument: device");
                    };
                    let Some(plugin) = args.get("plugin").and_then(Value::as_str) else {
                        return err_response(id, -32602, "Missing required argument: plugin");
                    };
                    let Some(artifact_id) = args.get("artifact_id").and_then(Value::as_str) else {
                        return err_response(id, -32602, "Missing required argument: artifact_id");
                    };
                    if !super::plugins::is_valid_plugin(plugin) {
                        return err_response(id, -32602, "Invalid plugin ID");
                    }
                    let valid_art = artifact_id.len() == 28
                        && artifact_id.starts_with("art_")
                        && artifact_id[4..]
                            .bytes()
                            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
                    if !valid_art {
                        return err_response(id, -32602, "Invalid artifact_id");
                    }
                    let offset = match args.get("offset") {
                        None | Some(Value::Null) => 0u64,
                        Some(v) => match v.as_u64() {
                            Some(n) => n,
                            None => {
                                return err_response(
                                    id,
                                    -32602,
                                    "Argument 'offset' must be a non-negative integer",
                                )
                            }
                        },
                    };
                    let max_bytes =
                        match args.get("max_bytes") {
                            None | Some(Value::Null) => 32_768u64,
                            Some(v) => match v.as_u64() {
                                Some(n) if (1..=32_768).contains(&n) => n,
                                _ => return err_response(
                                    id,
                                    -32602,
                                    "Argument 'max_bytes' must be an integer between 1 and 32768",
                                ),
                            },
                        };
                    invoke_device_rpc(
                        auth,
                        id,
                        device,
                        Some(plugin),
                        "read_artifact",
                        json!({
                            "artifact_id": artifact_id,
                            "offset": offset,
                            "max_bytes": max_bytes
                        }),
                    )
                }
                "smh_get_message" => {
                    let Some(mid) = args.get("message_id").and_then(Value::as_str) else {
                        return err_response(id, -32602, "Missing required argument: message_id");
                    };
                    let Some(db_lock) = DB.get() else {
                        return err_response(id, -32603, "Database unavailable");
                    };
                    let res = {
                        let db = db_lock.lock().unwrap();
                        super::agents::get_message_in_db(&db, mid)
                    };
                    match res {
                        Ok(Some(msg)) => {
                            if !auth.allows_agent(&msg.to_agent)
                                && !auth.allows_agent(&msg.from_agent)
                            {
                                super::audit::record(
                                    &auth.name,
                                    "smh_get_message",
                                    mid,
                                    "denied",
                                    &format!(
                                        "agent ACL (to={} from={})",
                                        msg.to_agent, msg.from_agent
                                    ),
                                );
                                return ok_response(
                                    id,
                                    json!({
                                        "content": [{ "type": "text", "text": format!("integration '{}' is not authorized to access message '{mid}'", auth.name) }],
                                        "isError": true
                                    }),
                                );
                            }
                            super::audit::record(&auth.name, "smh_get_message", mid, "ok", "");
                            ok_response(
                                id,
                                json!({
                                    "content": [{ "type": "text", "text": serde_json::to_string(&msg).unwrap_or_else(|_| "{}".into()) }],
                                    "isError": false
                                }),
                            )
                        }
                        Ok(None) => ok_response(
                            id,
                            json!({
                                "content": [{ "type": "text", "text": format!("unknown message_id: {mid}") }],
                                "isError": true
                            }),
                        ),
                        Err(e) => ok_response(
                            id,
                            json!({
                                "content": [{ "type": "text", "text": e.to_string() }],
                                "isError": true
                            }),
                        ),
                    }
                }
                "smh_list_inbox" => {
                    let Some(aid) = args.get("agent_id").and_then(Value::as_str) else {
                        return err_response(id, -32602, "Missing required argument: agent_id");
                    };
                    if !auth.allows_agent(aid) {
                        super::audit::record(
                            &auth.name,
                            "smh_list_inbox",
                            aid,
                            "denied",
                            "agent ACL",
                        );
                        return ok_response(
                            id,
                            json!({
                                "content": [{ "type": "text", "text": format!("integration '{}' is not authorized to access inbox for agent '{aid}'", auth.name) }],
                                "isError": true
                            }),
                        );
                    }
                    let limit = args
                        .get("limit")
                        .and_then(Value::as_u64)
                        .unwrap_or(20)
                        .clamp(1, 50) as usize;
                    let Some(db_lock) = DB.get() else {
                        return err_response(id, -32603, "Database unavailable");
                    };
                    let res = {
                        let db = db_lock.lock().unwrap();
                        super::agents::poll_inbox_in_db(&db, aid, limit)
                    };
                    match res {
                        Ok(msgs) => {
                            super::audit::record(
                                &auth.name,
                                "smh_list_inbox",
                                aid,
                                "ok",
                                &format!("count={}", msgs.len()),
                            );
                            ok_response(
                                id,
                                json!({
                                    "content": [{ "type": "text", "text": serde_json::to_string(&msgs).unwrap_or_else(|_| "[]".into()) }],
                                    "isError": false
                                }),
                            )
                        }
                        Err(e) => ok_response(
                            id,
                            json!({
                                "content": [{ "type": "text", "text": e.to_string() }],
                                "isError": true
                            }),
                        ),
                    }
                }
                "smh_ack_message" => {
                    let Some(mid) = args.get("message_id").and_then(Value::as_str) else {
                        return err_response(id, -32602, "Missing required argument: message_id");
                    };
                    let Some(aid) = args.get("agent_id").and_then(Value::as_str) else {
                        return err_response(id, -32602, "Missing required argument: agent_id");
                    };
                    if !auth.allows_agent(aid) {
                        super::audit::record(
                            &auth.name,
                            "smh_ack_message",
                            mid,
                            "denied",
                            &format!("agent ACL ({aid})"),
                        );
                        return ok_response(
                            id,
                            json!({
                                "content": [{ "type": "text", "text": format!("integration '{}' is not authorized to act as agent '{aid}'", auth.name) }],
                                "isError": true
                            }),
                        );
                    }
                    let Some(db_lock) = DB.get() else {
                        return err_response(id, -32603, "Database unavailable");
                    };
                    let res = {
                        let db = db_lock.lock().unwrap();
                        super::agents::ack_message_in_db(&db, mid, aid)
                    };
                    match res {
                        Ok(msg) => {
                            super::audit::record(&auth.name, "smh_ack_message", mid, "ok", aid);
                            ok_response(
                                id,
                                json!({
                                    "content": [{ "type": "text", "text": serde_json::to_string(&msg).unwrap_or_else(|_| "{}".into()) }],
                                    "isError": false
                                }),
                            )
                        }
                        Err(e) => ok_response(
                            id,
                            json!({
                                "content": [{ "type": "text", "text": e.to_string() }],
                                "isError": true
                            }),
                        ),
                    }
                }
                "smh_complete_message" => {
                    let Some(mid) = args.get("message_id").and_then(Value::as_str) else {
                        return err_response(id, -32602, "Missing required argument: message_id");
                    };
                    let Some(aid) = args.get("agent_id").and_then(Value::as_str) else {
                        return err_response(id, -32602, "Missing required argument: agent_id");
                    };
                    if !auth.allows_agent(aid) {
                        super::audit::record(
                            &auth.name,
                            "smh_complete_message",
                            mid,
                            "denied",
                            &format!("agent ACL ({aid})"),
                        );
                        return ok_response(
                            id,
                            json!({
                                "content": [{ "type": "text", "text": format!("integration '{}' is not authorized to act as agent '{aid}'", auth.name) }],
                                "isError": true
                            }),
                        );
                    }
                    let result = args.get("result").cloned().unwrap_or_else(|| json!({}));
                    let Some(db_lock) = DB.get() else {
                        return err_response(id, -32603, "Database unavailable");
                    };
                    let res = {
                        let db = db_lock.lock().unwrap();
                        // Allow direct ack -> in_progress -> completed or delivered -> completed via MCP
                        let _ = super::agents::ack_message_in_db(&db, mid, aid);
                        let _ = super::agents::start_message_in_db(&db, mid, aid);
                        super::agents::complete_message_in_db(&db, mid, aid, result)
                    };
                    match res {
                        Ok(msg) => {
                            super::audit::record(
                                &auth.name,
                                "smh_complete_message",
                                mid,
                                "ok",
                                aid,
                            );
                            ok_response(
                                id,
                                json!({
                                    "content": [{ "type": "text", "text": serde_json::to_string(&msg).unwrap_or_else(|_| "{}".into()) }],
                                    "isError": false
                                }),
                            )
                        }
                        Err(e) => ok_response(
                            id,
                            json!({
                                "content": [{ "type": "text", "text": e.to_string() }],
                                "isError": true
                            }),
                        ),
                    }
                }
                _ => err_response(id, -32602, "Unknown tool"),
            }
        }
        _ => err_response(id, -32601, "Method not found"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acl_parsing_and_matching() {
        assert_eq!(parse_device_acl(""), Some(vec![]));
        assert_eq!(parse_device_acl("*"), Some(vec![]));
        assert_eq!(
            parse_device_acl("dev-a, dev-b, dev-a"),
            Some(vec!["dev-a".to_string(), "dev-b".to_string()])
        );
        assert_eq!(parse_device_acl("bad/id"), None);

        assert_eq!(parse_plugin_acl(""), Some(vec![]));
        assert_eq!(parse_plugin_acl("*"), Some(vec![]));
        assert_eq!(
            parse_plugin_acl("sysinfo, files, demo_echo"),
            Some(vec![
                "sysinfo".to_string(),
                "files".to_string(),
                "demo_echo".to_string()
            ])
        );
        assert_eq!(parse_plugin_acl("bad/plugin"), None);

        assert_eq!(parse_agent_acl(""), Some(vec![]));
        assert_eq!(parse_agent_acl("*"), Some(vec!["*".to_string()]));
        assert_eq!(
            parse_agent_acl("agent-a, agent-b, agent-a"),
            Some(vec!["agent-a".to_string(), "agent-b".to_string()])
        );
        assert_eq!(parse_agent_acl("bad/agent"), None);

        let info = IntegrationInfo {
            name: "bot".into(),
            allowed_devices: vec!["dev-a".into()],
            allowed_plugins: vec!["sysinfo".into()],
            allowed_agents: vec!["agent-a".into()],
        };
        assert!(info.allows_device("dev-a"));
        assert!(!info.allows_device("dev-b"));
        assert!(info.allows_plugin("sysinfo"));
        assert!(!info.allows_plugin("files"));
        assert!(info.allows_agent("agent-a"));
        assert!(!info.allows_agent("agent-b"));

        let default_deny = IntegrationInfo {
            name: "unscoped".into(),
            allowed_devices: vec![],
            allowed_plugins: vec![],
            allowed_agents: vec![],
        };
        assert!(!default_deny.allows_agent("agent-a"));
        assert!(!default_deny.allows_all_agents());
    }
}
