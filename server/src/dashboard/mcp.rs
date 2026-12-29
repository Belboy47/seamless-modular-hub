use super::DB;
use rusqlite::{params, Connection};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io;
use subtle::ConstantTimeEq;

/// Maximum raw bytes materialized into a single MCP `image` content response (2 MiB raw,
/// ~2.67 MiB base64 JSON envelope).
pub const MAX_MCP_IMAGE_BYTES: usize = 2 * 1024 * 1024;
const MAX_MCP_IMAGE_CHUNKS: usize = 64;
const ARTIFACT_CHUNK_BYTES: u64 = 32_768;

pub(crate) fn credential_fingerprint(token_hash: &[u8]) -> String {
    token_hash
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntegrationInfo {
    pub name: String,
    /// Short non-secret fingerprint derived from the authenticated credential's SHA-256 hash.
    /// Prevents revoked/recreated or distinct same-name credentials from sharing artifact ownership.
    pub credential_id: String,
    pub allowed_devices: Vec<String>,
    pub allowed_plugins: Vec<String>,
    /// Explicit agent IDs this integration is authorized to act on behalf of.
    /// Empty means NO agents are allowed (default-deny). `"*"` explicitly grants all agents.
    pub allowed_agents: Vec<String>,
}

impl IntegrationInfo {
    pub fn requester_binding(&self) -> String {
        if self.credential_id.is_empty() {
            self.name.clone()
        } else {
            format!("{}:{}", self.name, self.credential_id)
        }
    }

    pub fn allows_device(&self, device: &str) -> bool {
        self.allowed_devices.is_empty() || self.allowed_devices.iter().any(|d| d == device)
    }

    /// For sensitive explicit-opt-in plugins (such as `windows_gui_read`),
    /// BOTH the target device AND the plugin must be explicitly present in the
    /// integration's ACL; legacy empty-list device wildcards do NOT grant access.
    pub fn allows_device_for_plugin(&self, device: &str, plugin: Option<&str>) -> bool {
        if let Some(p) = plugin {
            if super::plugins::requires_explicit_opt_in(p) {
                return self.allowed_devices.iter().any(|d| d == device);
            }
        }
        self.allows_device(device)
    }

    pub fn allows_plugin(&self, plugin: &str) -> bool {
        if super::plugins::requires_explicit_opt_in(plugin) {
            return self.allowed_plugins.iter().any(|p| p == plugin);
        }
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

pub(super) fn table_columns(db: &Connection, table: &str) -> io::Result<Vec<String>> {
    let mut stmt = db.prepare("SELECT name FROM pragma_table_info(?1)").map_err(io::Error::other)?;
    let rows = stmt
        .query_map([table], |r| r.get::<_, String>(0))
        .map_err(io::Error::other)?;
    let mut cols = Vec::new();
    for col in rows {
        cols.push(col.map_err(io::Error::other)?);
    }
    Ok(cols)
}

pub fn init(db: &Connection) -> io::Result<()> {
    let tx = db.unchecked_transaction().map_err(io::Error::other)?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS integrations(name TEXT PRIMARY KEY NOT NULL, token_hash BLOB NOT NULL);
         CREATE TABLE IF NOT EXISTS integration_acls(
             name TEXT PRIMARY KEY NOT NULL,
             allowed_devices TEXT NOT NULL DEFAULT '',
             allowed_plugins TEXT NOT NULL DEFAULT '',
             allowed_agents TEXT NOT NULL DEFAULT ''
         )",
    )
    .map_err(io::Error::other)?;
    let cols = table_columns(&tx, "integration_acls")?;
    if !cols.iter().any(|c| c == "allowed_agents") {
        tx.execute(
            "ALTER TABLE integration_acls ADD COLUMN allowed_agents TEXT NOT NULL DEFAULT ''",
            [],
        )
        .map_err(io::Error::other)?;
    }
    tx.commit().map_err(io::Error::other)?;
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
        credential_id: String::new(),
        allowed_devices,
        allowed_plugins,
        allowed_agents,
    }))
}

/// Re-verifies that the exact authenticated credential (name + credential_id fingerprint)
/// is still active and non-expired, returning its current live ACLs.
pub(crate) fn verify_credential_live(
    auth: &IntegrationInfo,
) -> io::Result<Option<IntegrationInfo>> {
    let Some(db_lock) = DB.get() else {
        return Ok(None);
    };
    let db = db_lock.lock().unwrap();
    let mut active = false;
    {
        let mut stmt = db
            .prepare("SELECT token_hash FROM integrations WHERE name=?1")
            .map_err(io::Error::other)?;
        let rows = stmt
            .query_map([&auth.name], |r| r.get::<_, Vec<u8>>(0))
            .map_err(io::Error::other)?;
        for row in rows {
            let stored = row.map_err(io::Error::other)?;
            if auth.credential_id.is_empty()
                || credential_fingerprint(&stored) == auth.credential_id
            {
                active = true;
                break;
            }
        }
    }
    if !active {
        let now = super::metrics::now_secs();
        let mut stmt = db
            .prepare(
                "SELECT token_hash FROM oauth_tokens WHERE integration_name=?1 AND expires_at > ?2",
            )
            .map_err(io::Error::other)?;
        let rows = stmt
            .query_map(params![&auth.name, now], |r| r.get::<_, Vec<u8>>(0))
            .map_err(io::Error::other)?;
        for row in rows {
            let stored = row.map_err(io::Error::other)?;
            if auth.credential_id.is_empty()
                || credential_fingerprint(&stored) == auth.credential_id
            {
                active = true;
                break;
            }
        }
    }
    if !active {
        return Ok(None);
    }
    let (allowed_devices, allowed_plugins, allowed_agents) = load_acl_in_db(&db, &auth.name)?;
    Ok(Some(IntegrationInfo {
        name: auth.name.clone(),
        credential_id: auth.credential_id.clone(),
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
            credential_id: String::new(),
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
            credential_id: credential_fingerprint(&supplied),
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

static NEXT_MCP_REQUEST_SEQ: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(1);

fn next_correlation_request_id() -> String {
    let seq = NEXT_MCP_REQUEST_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    format!("req_{ms}_{seq}")
}

fn attach_hub_timing(
    mut result: Value,
    request_id: &str,
    hub_rpc_ms: u64,
    hub_total_ms: u64,
    client_timing: Option<Value>,
) -> Value {
    let timing_obj = json!({
        "request_id": request_id,
        "hub_rpc_ms": hub_rpc_ms,
        "hub_total_ms": hub_total_ms,
        "client": client_timing,
        "unavailable_phases": [
            "provider_model_wall_ms",
            "provider_to_hub_network_ms"
        ]
    });
    if let Some(obj) = result.as_object_mut() {
        obj.insert("_smh_timing".to_string(), timing_obj);
    }
    result
}

#[derive(Deserialize)]
struct DeviceRpcReply {
    ok: bool,
    result: Option<Value>,
    error: Option<String>,
    #[serde(default)]
    timing: Option<Value>,
}

fn invoke_device_rpc(
    auth: &IntegrationInfo,
    id: Value,
    device: &str,
    plugin: Option<&str>,
    op: &str,
    args: Value,
) -> (u16, String) {
    let t_hub_total = std::time::Instant::now();
    let request_id = next_correlation_request_id();
    if !crate::valid_id(device) {
        return err_response(id, -32602, "Invalid device ID");
    }
    if !auth.allows_device_for_plugin(device, plugin) {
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
    let requester = auth.requester_binding();
    let t_hub_rpc = std::time::Instant::now();
    match super::pair::call_device_plugin_op_with_request_id(
        device,
        plugin,
        Some(&requester),
        Some(&request_id),
        op,
        args,
    ) {
        Ok(raw) => match serde_json::from_slice::<DeviceRpcReply>(&raw) {
            Ok(reply) if reply.ok => {
                let hub_rpc_ms = t_hub_rpc.elapsed().as_millis() as u64;
                let hub_total_ms = t_hub_total.elapsed().as_millis() as u64;
                super::audit::record(
                    &auth.name,
                    op,
                    device,
                    "ok",
                    &format!("request_id={request_id} hub_rpc_ms={hub_rpc_ms}"),
                );
                let enriched = attach_hub_timing(
                    reply.result.unwrap_or(Value::Null),
                    &request_id,
                    hub_rpc_ms,
                    hub_total_ms,
                    reply.timing,
                );
                ok_response(
                    id,
                    json!({
                        "content": [{
                            "type": "text",
                            "text": enriched.to_string()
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
        Err(_) if serde_json::from_slice::<serde::de::IgnoredAny>(body).is_err() => {
            return (400, err_response(Value::Null, -32700, "Parse error").1);
        }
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
                        "name": "read_plugin_image",
                        "description": "Materialize a bounded staged image artifact (PNG, JPEG, or WebP; max 2 MiB raw) into an MCP image content block, enforcing per-chunk credential/ACL/policy checks, MIME/magic validation, and SHA-256 integrity.",
                        "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false },
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "device": { "type": "string", "description": "Paired device ID" },
                                "plugin": { "type": "string", "description": "Plugin ID that produced the image artifact" },
                                "artifact_id": { "type": "string", "description": "Opaque artifact_id returned by the plugin call" }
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
                "read_plugin_image" => {
                    let Some(device) = args.get("device").and_then(Value::as_str) else {
                        return err_response(id, -32602, "Missing required argument: device");
                    };
                    let Some(plugin) = args.get("plugin").and_then(Value::as_str) else {
                        return err_response(id, -32602, "Missing required argument: plugin");
                    };
                    let Some(artifact_id) = args.get("artifact_id").and_then(Value::as_str) else {
                        return err_response(id, -32602, "Missing required argument: artifact_id");
                    };
                    materialize_plugin_image(auth, id, device, plugin, artifact_id)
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

fn valid_artifact_id(id: &str) -> bool {
    id.len() == 28
        && id.starts_with("art_")
        && id[4..]
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_allowed_image_mime(mime: &str) -> bool {
    matches!(mime, "image/png" | "image/jpeg" | "image/webp")
}

fn valid_image_magic(mime: &str, bytes: &[u8]) -> bool {
    match mime {
        "image/png" => bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
        "image/jpeg" => bytes.starts_with(&[0xFF, 0xD8, 0xFF]),
        "image/webp" => bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP",
        _ => false,
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn encode_base64(input: &[u8]) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    STANDARD.encode(input)
}

fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err("invalid base64 length".to_string());
    }
    let val = |b: u8| -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for (idx, quad) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let is_last = (idx + 1) * 4 == bytes.len();
        let a = val(quad[0]).ok_or_else(|| "invalid base64 character".to_string())?;
        let b = val(quad[1]).ok_or_else(|| "invalid base64 character".to_string())?;
        if quad[2] == b'=' {
            if !is_last || quad[3] != b'=' {
                return Err("invalid base64 padding".to_string());
            }
            out.push(((a << 2) | (b >> 4)) as u8);
        } else if quad[3] == b'=' {
            if !is_last {
                return Err("invalid base64 padding".to_string());
            }
            let c = val(quad[2]).ok_or_else(|| "invalid base64 character".to_string())?;
            out.push(((a << 2) | (b >> 4)) as u8);
            out.push((((b & 0x0F) << 4) | (c >> 2)) as u8);
        } else {
            let c = val(quad[2]).ok_or_else(|| "invalid base64 character".to_string())?;
            let d = val(quad[3]).ok_or_else(|| "invalid base64 character".to_string())?;
            out.push(((a << 2) | (b >> 4)) as u8);
            out.push((((b & 0x0F) << 4) | (c >> 2)) as u8);
            out.push((((c & 0x03) << 6) | d) as u8);
        }
    }
    Ok(out)
}

#[derive(Deserialize)]
struct ArtifactChunkReply {
    artifact_id: String,
    plugin: String,
    mime_type: String,
    offset: usize,
    chunk_bytes: usize,
    next_offset: usize,
    total_bytes: usize,
    eof: bool,
    chunk_sha256: String,
    artifact_sha256: String,
    data_base64: String,
}

fn image_tool_err(
    auth: &IntegrationInfo,
    device: &str,
    status: &str,
    id: Value,
    msg: &str,
) -> (u16, String) {
    super::audit::record(&auth.name, "read_plugin_image", device, status, msg);
    ok_response(
        id,
        json!({
            "content": [{ "type": "text", "text": msg }],
            "isError": true
        }),
    )
}

fn materialize_plugin_image(
    auth: &IntegrationInfo,
    id: Value,
    device: &str,
    plugin: &str,
    artifact_id: &str,
) -> (u16, String) {
    if !crate::valid_id(device) {
        return err_response(id, -32602, "Invalid device ID");
    }
    if !super::plugins::is_valid_plugin(plugin) {
        return err_response(id, -32602, "Invalid plugin ID");
    }
    if !valid_artifact_id(artifact_id) {
        return err_response(id, -32602, "Invalid artifact_id");
    }

    let requester = auth.requester_binding();
    let mut offset: usize = 0;
    let mut expected_mime: Option<String> = None;
    let mut expected_total: Option<usize> = None;
    let mut expected_sha: Option<String> = None;
    let mut assembled: Vec<u8> = Vec::new();

    for _ in 0..MAX_MCP_IMAGE_CHUNKS {
        // Per-chunk live credential, ACL, and hub policy recheck (fail closed on revocation/disable).
        let live_auth = match verify_credential_live(auth) {
            Ok(Some(info)) => info,
            Ok(None) => {
                return image_tool_err(
                    auth,
                    device,
                    "denied",
                    id,
                    "integration credential has been revoked or expired",
                );
            }
            Err(e) => {
                return image_tool_err(auth, device, "error", id, &e.to_string());
            }
        };
        if !live_auth.allows_device_for_plugin(device, Some(plugin)) {
            return image_tool_err(
                auth,
                device,
                "denied",
                id,
                &format!(
                    "integration '{}' is not allowed to access device '{device}'",
                    auth.name
                ),
            );
        }
        if !live_auth.allows_plugin(plugin) {
            return image_tool_err(
                auth,
                device,
                "denied",
                id,
                &format!(
                    "integration '{}' is not allowed to use plugin '{plugin}'",
                    auth.name
                ),
            );
        }
        match super::plugins::desired_enabled(device, plugin) {
            Ok(true) => {}
            Ok(false) => {
                return image_tool_err(
                    auth,
                    device,
                    "denied",
                    id,
                    &format!("plugin '{plugin}' is disabled by hub policy for device '{device}'"),
                );
            }
            Err(e) => {
                return image_tool_err(auth, device, "error", id, &e.to_string());
            }
        }

        let raw_reply = match super::pair::call_device_plugin_op_for(
            device,
            Some(plugin),
            Some(&requester),
            "read_artifact",
            json!({
                "artifact_id": artifact_id,
                "offset": offset,
                "max_bytes": ARTIFACT_CHUNK_BYTES
            }),
        ) {
            Ok(r) => r,
            Err(e) => return image_tool_err(auth, device, "error", id, &e),
        };
        let reply: DeviceRpcReply = match serde_json::from_slice(&raw_reply) {
            Ok(r) => r,
            Err(_) => {
                return image_tool_err(auth, device, "error", id, "invalid response from device");
            }
        };
        if !reply.ok {
            let err_text = reply
                .error
                .unwrap_or_else(|| "device denied request".into());
            return image_tool_err(auth, device, "denied", id, &err_text);
        }
        let chunk: ArtifactChunkReply = match reply
            .result
            .and_then(|v| serde_json::from_value::<ArtifactChunkReply>(v).ok())
        {
            Some(c) => c,
            None => {
                return image_tool_err(
                    auth,
                    device,
                    "error",
                    id,
                    "malformed artifact chunk from device",
                );
            }
        };

        if chunk.artifact_id != artifact_id || chunk.plugin != plugin || chunk.offset != offset {
            return image_tool_err(
                auth,
                device,
                "error",
                id,
                "artifact chunk metadata mismatch",
            );
        }
        if !is_allowed_image_mime(&chunk.mime_type) {
            return image_tool_err(
                auth,
                device,
                "denied",
                id,
                &format!(
                    "artifact MIME type '{}' is not an allowed image type (expected image/png, image/jpeg, or image/webp)",
                    chunk.mime_type
                ),
            );
        }
        if chunk.total_bytes == 0 || chunk.total_bytes > MAX_MCP_IMAGE_BYTES {
            return image_tool_err(
                auth,
                device,
                "denied",
                id,
                &format!(
                    "image artifact size {} exceeds MCP image materialization limit ({MAX_MCP_IMAGE_BYTES} bytes)",
                    chunk.total_bytes
                ),
            );
        }
        if let Some(ref m) = expected_mime {
            if m != &chunk.mime_type {
                return image_tool_err(auth, device, "error", id, "inconsistent image MIME type");
            }
        } else {
            expected_mime = Some(chunk.mime_type.clone());
        }
        if let Some(t) = expected_total {
            if t != chunk.total_bytes {
                return image_tool_err(auth, device, "error", id, "inconsistent artifact size");
            }
        } else {
            expected_total = Some(chunk.total_bytes);
            assembled.reserve(chunk.total_bytes.min(MAX_MCP_IMAGE_BYTES));
        }
        if let Some(ref s) = expected_sha {
            if s != &chunk.artifact_sha256 {
                return image_tool_err(auth, device, "error", id, "inconsistent artifact digest");
            }
        } else {
            expected_sha = Some(chunk.artifact_sha256.clone());
        }

        let decoded = match decode_base64(&chunk.data_base64) {
            Ok(d) => d,
            Err(_) => {
                return image_tool_err(
                    auth,
                    device,
                    "error",
                    id,
                    "invalid base64 in artifact chunk",
                );
            }
        };
        if decoded.len() != chunk.chunk_bytes
            || chunk.next_offset != offset.saturating_add(decoded.len())
        {
            return image_tool_err(auth, device, "error", id, "artifact chunk length mismatch");
        }
        if sha256_hex(&decoded) != chunk.chunk_sha256 {
            return image_tool_err(auth, device, "error", id, "artifact chunk digest mismatch");
        }
        if assembled.len().saturating_add(decoded.len()) > MAX_MCP_IMAGE_BYTES {
            return image_tool_err(
                auth,
                device,
                "denied",
                id,
                "materialized image exceeded maximum allowed size",
            );
        }
        assembled.extend_from_slice(&decoded);
        offset = chunk.next_offset;

        if chunk.eof {
            let total = expected_total.unwrap_or(0);
            let mime = expected_mime.unwrap_or_default();
            let sha = expected_sha.unwrap_or_default();
            if assembled.len() != total {
                return image_tool_err(
                    auth,
                    device,
                    "error",
                    id,
                    "reassembled image length mismatch",
                );
            }
            let actual_sha = sha256_hex(&assembled);
            if actual_sha != sha {
                return image_tool_err(
                    auth,
                    device,
                    "error",
                    id,
                    "reassembled image SHA-256 digest mismatch",
                );
            }
            if !valid_image_magic(&mime, &assembled) {
                return image_tool_err(
                    auth,
                    device,
                    "error",
                    id,
                    &format!("image magic bytes do not match declared MIME '{mime}'"),
                );
            }
            let meta = json!({
                "artifact_id": artifact_id,
                "plugin": plugin,
                "mime_type": mime,
                "total_bytes": total,
                "sha256": actual_sha
            });
            super::audit::record(
                &auth.name,
                "read_plugin_image",
                device,
                "ok",
                &format!("plugin={plugin} bytes={total} mime={mime}"),
            );
            return ok_response(
                id,
                json!({
                    "content": [
                        {
                            "type": "image",
                            "data": encode_base64(&assembled),
                            "mimeType": mime
                        },
                        {
                            "type": "text",
                            "text": meta.to_string()
                        }
                    ],
                    "isError": false
                }),
            );
        }
        if decoded.is_empty() {
            return image_tool_err(
                auth,
                device,
                "error",
                id,
                "zero-byte non-eof artifact chunk",
            );
        }
    }

    image_tool_err(
        auth,
        device,
        "error",
        id,
        "artifact exceeded maximum chunk count for MCP image materialization",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hub_timing_attaches_correlation_and_unavailable_phases_without_mutating_non_objects() {
        let rid1 = next_correlation_request_id();
        let rid2 = next_correlation_request_id();
        assert!(rid1.starts_with("req_"));
        assert_ne!(rid1, rid2);

        let obj = attach_hub_timing(
            json!({ "ok": true }),
            &rid1,
            12,
            15,
            Some(json!({ "process_spawn_ms": 3, "plugin_exec_ms": 8 })),
        );
        assert_eq!(obj["_smh_timing"]["request_id"], rid1);
        assert_eq!(obj["_smh_timing"]["hub_rpc_ms"], 12);
        assert_eq!(obj["_smh_timing"]["hub_total_ms"], 15);
        assert_eq!(obj["_smh_timing"]["client"]["process_spawn_ms"], 3);
        let unavail = obj["_smh_timing"]["unavailable_phases"].as_array().unwrap();
        assert!(unavail.iter().any(|v| v == "provider_model_wall_ms"));

        let prim = attach_hub_timing(json!("raw"), &rid1, 1, 2, None);
        assert_eq!(prim, json!("raw"));
    }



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
            credential_id: "0123456789abcdef".into(),
            allowed_devices: vec!["dev-a".into()],
            allowed_plugins: vec!["sysinfo".into()],
            allowed_agents: vec!["agent-a".into()],
        };
        assert!(info.allows_device("dev-a"));
        assert!(!info.allows_device("dev-b"));
        assert!(info.allows_plugin("sysinfo"));
        assert!(!info.allows_plugin("files"));
        assert!(!info.allows_plugin("windows_gui_read"));
        assert!(info.allows_agent("agent-a"));
        assert!(!info.allows_agent("agent-b"));
        assert_eq!(info.requester_binding(), "bot:0123456789abcdef");

        // Legacy wildcard (empty allowed_plugins) still allows non-GUI plugins,
        // but MUST NOT implicitly grant explicit-opt-in GUI plugins.
        let default_deny = IntegrationInfo {
            name: "unscoped".into(),
            credential_id: "fedcba9876543210".into(),
            allowed_devices: vec![],
            allowed_plugins: vec![],
            allowed_agents: vec![],
        };
        assert!(default_deny.allows_plugin("sysinfo"));
        assert!(default_deny.allows_plugin("files"));
        assert!(!default_deny.allows_plugin("windows_gui_read"));
        assert!(!default_deny.allows_plugin("windows_gui_input"));
        assert!(!default_deny.allows_agent("agent-a"));
        assert!(!default_deny.allows_all_agents());

        let gui_opted_in = IntegrationInfo {
            name: "gui-bot".into(),
            credential_id: "aaaaaaaaaaaaaaaa".into(),
            allowed_devices: vec!["dev-a".into()],
            allowed_plugins: vec!["windows_gui_read".into()],
            allowed_agents: vec![],
        };
        assert!(gui_opted_in.allows_plugin("windows_gui_read"));
        assert!(gui_opted_in.allows_device_for_plugin("dev-a", Some("windows_gui_read")));
        assert!(!gui_opted_in.allows_device_for_plugin("dev-b", Some("windows_gui_read")));
        assert!(!gui_opted_in.allows_plugin("windows_gui_input"));

        // Explicit plugin + empty legacy device wildcard MUST NOT grant GUI access,
        // while preserving legacy wildcard behavior for non-GUI plugins.
        let gui_wild_dev = IntegrationInfo {
            name: "gui-wild-dev".into(),
            credential_id: "bbbbbbbbbbbbbbbb".into(),
            allowed_devices: vec![],
            allowed_plugins: vec!["windows_gui_read".into(), "sysinfo".into()],
            allowed_agents: vec![],
        };
        assert!(gui_wild_dev.allows_plugin("windows_gui_read"));
        assert!(!gui_wild_dev.allows_device_for_plugin("dev-a", Some("windows_gui_read")));
        assert!(gui_wild_dev.allows_device_for_plugin("dev-a", Some("sysinfo")));
        assert!(gui_wild_dev.allows_device_for_plugin("dev-a", None));
    }

    #[test]
    fn image_materialization_helpers_fail_closed_on_bad_mime_magic_or_b64() {
        let png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
        let jpg = b"\xFF\xD8\xFF\xE0\x00\x10JFIF";
        let webp = b"RIFF\x10\x00\x00\x00WEBP";
        assert!(is_allowed_image_mime("image/png"));
        assert!(is_allowed_image_mime("image/jpeg"));
        assert!(is_allowed_image_mime("image/webp"));
        assert!(!is_allowed_image_mime("application/octet-stream"));
        assert!(!is_allowed_image_mime("image/svg+xml"));

        assert!(valid_image_magic("image/png", png));
        assert!(!valid_image_magic("image/png", jpg));
        assert!(valid_image_magic("image/jpeg", jpg));
        assert!(!valid_image_magic("image/jpeg", png));
        assert!(valid_image_magic("image/webp", webp));
        assert!(!valid_image_magic(
            "image/webp",
            b"RIFF\x00\x00\x00\x00WAVE"
        ));

        let encoded = encode_base64(png);
        assert_eq!(decode_base64(&encoded).unwrap(), png);
        assert!(decode_base64("not!valid@b64").is_err());
        assert!(decode_base64("abc").is_err());
    }

    fn legacy_encode_base64(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[((n >> 6) & 63) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(n & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    #[test]
    fn encode_base64_matches_legacy_and_decode_preserves_contract() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};

        for len in [0usize, 1, 2, 3, 4, 5, 6, 31, 32, 33, 256] {
            let input: Vec<u8> = (0..len).map(|i| (i % 256) as u8).collect();
            let got = encode_base64(&input);
            assert_eq!(got, legacy_encode_base64(&input), "mismatch at len={len}");
            assert_eq!(decode_base64(&got).unwrap(), input);
            assert_eq!(STANDARD.decode(&got).unwrap(), input);
        }

        // Empty input accepted by mcp.rs::decode_base64 (unlike mcp_events::b64_decode)
        assert_eq!(decode_base64("").unwrap(), Vec::<u8>::new());
        // Strict standard alphabet: URL-safe chars rejected
        assert!(decode_base64("-_==").is_err());
        // Non-final padding rejected
        assert!(decode_base64("AA==AAAA").is_err());
        // Non-zero trailing bits still accepted by existing decoder (unlike default STANDARD)
        assert_eq!(decode_base64("AB==").unwrap(), vec![0]);
        assert!(STANDARD.decode("AB==").is_err());
        // All 256 byte values exercise '+' and '/'
        let all: Vec<u8> = (0..=255u8).collect();
        let all_enc = encode_base64(&all);
        assert_eq!(all_enc.len(), 344);
        assert!(all_enc.ends_with("/P3+/w=="));
    }

    #[test]
    fn init_migrates_legacy_integration_acls_and_fails_closed_on_ddl_error() {
        // Fresh DB idempotent
        let fresh = Connection::open_in_memory().unwrap();
        init(&fresh).unwrap();
        init(&fresh).unwrap();
        let cols = table_columns(&fresh, "integration_acls").unwrap();
        assert!(cols.iter().any(|c| c == "allowed_agents"));

        // Legacy DB missing allowed_agents preserves existing ACL rows
        let legacy = Connection::open_in_memory().unwrap();
        legacy
            .execute_batch(
                "CREATE TABLE integration_acls(
                    name TEXT PRIMARY KEY NOT NULL,
                    allowed_devices TEXT NOT NULL DEFAULT '',
                    allowed_plugins TEXT NOT NULL DEFAULT ''
                );
                INSERT INTO integration_acls(name, allowed_devices, allowed_plugins)
                VALUES ('client-a', 'dev-1', 'files');",
            )
            .unwrap();
        init(&legacy).unwrap();
        let (devs, plugs, agents) = load_acl_in_db(&legacy, "client-a").unwrap();
        assert_eq!(devs, vec!["dev-1"]);
        assert_eq!(plugs, vec!["files"]);
        assert!(agents.is_empty());

        // Read-only DB fails closed instead of swallowing ALTER error
        let ro = Connection::open_in_memory().unwrap();
        ro.execute_batch(
            "CREATE TABLE integration_acls(
                name TEXT PRIMARY KEY NOT NULL,
                allowed_devices TEXT NOT NULL DEFAULT '',
                allowed_plugins TEXT NOT NULL DEFAULT ''
            );
            PRAGMA query_only = ON;",
        )
        .unwrap();
        assert!(init(&ro).is_err());
        let ro_cols = table_columns(&ro, "integration_acls").unwrap();
        assert!(!ro_cols.iter().any(|c| c == "allowed_agents"));
    }
}
