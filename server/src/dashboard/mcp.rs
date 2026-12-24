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
}

impl IntegrationInfo {
    pub fn allows_device(&self, device: &str) -> bool {
        self.allowed_devices.is_empty() || self.allowed_devices.iter().any(|d| d == device)
    }

    pub fn allows_plugin(&self, plugin: &str) -> bool {
        self.allowed_plugins.is_empty() || self.allowed_plugins.iter().any(|p| p == plugin)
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

pub fn init(db: &Connection) -> io::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS integrations(name TEXT PRIMARY KEY NOT NULL, token_hash BLOB NOT NULL);
         CREATE TABLE IF NOT EXISTS integration_acls(
             name TEXT PRIMARY KEY NOT NULL,
             allowed_devices TEXT NOT NULL DEFAULT '',
             allowed_plugins TEXT NOT NULL DEFAULT ''
         )",
    )
    .map_err(io::Error::other)
}

pub(crate) fn load_acl_in_db(
    db: &Connection,
    name: &str,
) -> io::Result<(Vec<String>, Vec<String>)> {
    let mut stmt = db
        .prepare("SELECT allowed_devices, allowed_plugins FROM integration_acls WHERE name=?1")
        .map_err(io::Error::other)?;
    let mut rows = stmt.query([name]).map_err(io::Error::other)?;
    if let Some(row) = rows.next().map_err(io::Error::other)? {
        let devs: String = row.get(0).map_err(io::Error::other)?;
        let plugs: String = row.get(1).map_err(io::Error::other)?;
        Ok((
            parse_device_acl(&devs).unwrap_or_default(),
            parse_plugin_acl(&plugs).unwrap_or_default(),
        ))
    } else {
        Ok((Vec::new(), Vec::new()))
    }
}

pub fn create_token(
    name: &str,
    devices_raw: &str,
    plugins_raw: &str,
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
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|_| io::Error::other("random source unavailable"))?;
    let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    let token = format!("smh_{hex}");
    let hash: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    let devs_csv = devs.join(",");
    let plugs_csv = plugs.join(",");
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
            "INSERT OR REPLACE INTO integration_acls(name, allowed_devices, allowed_plugins) VALUES (?1, ?2, ?3)",
            params![name, devs_csv, plugs_csv],
        )
        .map_err(io::Error::other)?;
    }
    let scope = format!(
        "devices={} plugins={}",
        if devs.is_empty() { "*" } else { &devs_csv },
        if plugs.is_empty() { "*" } else { &plugs_csv }
    );
    super::audit::record("admin", "token_create", name, "ok", &scope);
    Ok(Some(token))
}

pub fn update_acl(name: &str, devices_raw: &str, plugins_raw: &str) -> io::Result<Option<bool>> {
    if !crate::valid_id(name) {
        return Ok(None);
    }
    let Some(devs) = parse_device_acl(devices_raw) else {
        return Ok(None);
    };
    let Some(plugs) = parse_plugin_acl(plugins_raw) else {
        return Ok(None);
    };
    let devs_csv = devs.join(",");
    let plugs_csv = plugs.join(",");
    let exists = {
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
            false
        } else {
            db.execute(
                "INSERT OR REPLACE INTO integration_acls(name, allowed_devices, allowed_plugins) VALUES (?1, ?2, ?3)",
                params![name, devs_csv, plugs_csv],
            )
            .map_err(io::Error::other)?;
            true
        }
    };
    if exists {
        let scope = format!(
            "devices={} plugins={}",
            if devs.is_empty() { "*" } else { &devs_csv },
            if plugs.is_empty() { "*" } else { &plugs_csv }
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
        let (allowed_devices, allowed_plugins) = load_acl_in_db(&db, &name)?;
        out.push(IntegrationInfo {
            name,
            allowed_devices,
            allowed_plugins,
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
        let (allowed_devices, allowed_plugins) = load_acl_in_db(&db, &name)?;
        Ok(Some(IntegrationInfo {
            name,
            allowed_devices,
            allowed_plugins,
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
    match super::pair::call_device_op(device, op, args) {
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
                Some("2025-06-18") => "2025-06-18",
                _ => "2025-03-26",
            };
            ok_response(
                id,
                json!({
                    "protocolVersion": negotiated,
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "smh-server", "version": "0.1.0" }
                }),
            )
        }
        "tools/list" => ok_response(
            id,
            json!({
                "tools": [
                    {
                        "name": "list_devices",
                        "description": "List paired devices and whether each is currently online.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {},
                            "additionalProperties": false
                        }
                    },
                    {
                        "name": "list_files",
                        "description": "List files inside the approved folder on an online paired device (files plugin).",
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
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "device": { "type": "string", "description": "Paired device ID" }
                            },
                            "required": ["device"],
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
            parse_plugin_acl("sysinfo, files"),
            Some(vec!["sysinfo".to_string(), "files".to_string()])
        );
        assert_eq!(parse_plugin_acl("unknown_plugin"), None);

        let info = IntegrationInfo {
            name: "bot".into(),
            allowed_devices: vec!["dev-a".into()],
            allowed_plugins: vec!["sysinfo".into()],
        };
        assert!(info.allows_device("dev-a"));
        assert!(!info.allows_device("dev-b"));
        assert!(info.allows_plugin("sysinfo"));
        assert!(!info.allows_plugin("files"));
    }
}
