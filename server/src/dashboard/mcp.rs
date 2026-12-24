use super::DB;
use rusqlite::{params, Connection};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io;
use subtle::ConstantTimeEq;

pub fn init(db: &Connection) -> io::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS integrations(name TEXT PRIMARY KEY NOT NULL, token_hash BLOB NOT NULL)",
    )
    .map_err(io::Error::other)
}

pub fn create_token(name: &str) -> io::Result<Option<String>> {
    if !crate::valid_id(name) {
        return Ok(None);
    }
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|_| io::Error::other("random source unavailable"))?;
    let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    let token = format!("smh_{hex}");
    let hash: [u8; 32] = Sha256::digest(token.as_bytes()).into();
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
    Ok(Some(token))
}

pub fn revoke_token(name: &str) -> io::Result<bool> {
    let db = DB.get().unwrap().lock().unwrap();
    let removed = db
        .execute("DELETE FROM integrations WHERE name=?1", [name])
        .map_err(io::Error::other)?;
    Ok(removed > 0)
}

pub fn list_tokens() -> io::Result<Vec<String>> {
    let db = DB.get().unwrap().lock().unwrap();
    let mut stmt = db
        .prepare("SELECT name FROM integrations ORDER BY name")
        .map_err(io::Error::other)?;
    let mut out = Vec::new();
    for row in stmt
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(io::Error::other)?
    {
        out.push(row.map_err(io::Error::other)?);
    }
    Ok(out)
}

pub fn authenticate(auth_header: Option<&str>) -> io::Result<bool> {
    let Some(token) = auth_header.and_then(|v| v.strip_prefix("Bearer ")) else {
        return Ok(false);
    };
    if token.is_empty() || token.len() > 256 {
        return Ok(false);
    }
    let supplied: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    let db = DB.get().unwrap().lock().unwrap();
    let mut stmt = db
        .prepare("SELECT token_hash FROM integrations")
        .map_err(io::Error::other)?;
    let mut matched = false;
    for row in stmt
        .query_map([], |r| r.get::<_, Vec<u8>>(0))
        .map_err(io::Error::other)?
    {
        let stored = row.map_err(io::Error::other)?;
        if stored.len() == 32 && bool::from(stored.as_slice().ct_eq(&supplied)) {
            matched = true;
        }
    }
    Ok(matched)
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
    id: Value,
    device: &str,
    plugin: Option<&str>,
    op: &str,
    args: Value,
) -> (u16, String) {
    if !crate::valid_id(device) {
        return err_response(id, -32602, "Invalid device ID");
    }
    if let Some(plugin_name) = plugin {
        match super::plugins::is_enabled(device, plugin_name) {
            Ok(true) => {}
            Ok(false) => {
                return ok_response(
                    id,
                    json!({
                        "content": [{
                            "type": "text",
                            "text": format!("plugin '{plugin_name}' is disabled for device '{device}'")
                        }],
                        "isError": true
                    }),
                );
            }
            Err(e) => {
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
    let payload = serde_json::to_vec(&json!({
        "id": 1,
        "op": op,
        "args": args
    }))
    .unwrap();
    match super::pair::call_device(device, payload) {
        Ok(raw) => match serde_json::from_slice::<DeviceRpcReply>(&raw) {
            Ok(reply) if reply.ok => ok_response(
                id,
                json!({
                    "content": [{
                        "type": "text",
                        "text": reply.result.unwrap_or(Value::Null).to_string()
                    }],
                    "isError": false
                }),
            ),
            Ok(reply) => ok_response(
                id,
                json!({
                    "content": [{
                        "type": "text",
                        "text": reply.error.unwrap_or_else(|| "device denied request".into())
                    }],
                    "isError": true
                }),
            ),
            Err(_) => ok_response(
                id,
                json!({
                    "content": [{ "type": "text", "text": "invalid response from device" }],
                    "isError": true
                }),
            ),
        },
        Err(msg) => ok_response(
            id,
            json!({
                "content": [{ "type": "text", "text": msg }],
                "isError": true
            }),
        ),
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

pub fn handle_rpc(body: &[u8]) -> (u16, String) {
    let req = match serde_json::from_slice::<JsonRpcRequest>(body) {
        Ok(r) if r.jsonrpc == "2.0" => r,
        _ => return (400, err_response(Value::Null, -32600, "Invalid Request").1),
    };
    if req.method == "notifications/initialized" {
        return (202, String::new());
    }
    let id = req.id.unwrap_or(Value::Null);
    match req.method.as_str() {
        "initialize" => ok_response(
            id,
            json!({
                "protocolVersion": "2025-03-26",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "smh-server", "version": "0.1.0" }
            }),
        ),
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
                            .map(|(d, online)| json!({ "device": d, "online": online }))
                            .collect();
                        ok_response(
                            id,
                            json!({
                                "content": [{ "type": "text", "text": Value::Array(list).to_string() }],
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
                },
                "list_files" => {
                    let Some(device) = args.get("device").and_then(Value::as_str) else {
                        return err_response(id, -32602, "Missing required argument: device");
                    };
                    let path = args.get("path").and_then(Value::as_str).unwrap_or("");
                    invoke_device_rpc(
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
                    invoke_device_rpc(id, device, Some("sysinfo"), "device_info", json!({}))
                }
                "list_plugins" => {
                    let Some(device) = args.get("device").and_then(Value::as_str) else {
                        return err_response(id, -32602, "Missing required argument: device");
                    };
                    invoke_device_rpc(id, device, None, "list_plugins", json!({}))
                }
                _ => err_response(id, -32602, "Unknown tool"),
            }
        }
        _ => err_response(id, -32601, "Method not found"),
    }
}
