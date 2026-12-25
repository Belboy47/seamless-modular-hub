use super::{
    audit,
    mcp::IntegrationInfo,
    metrics::{self, now_secs},
    DB,
};
use rusqlite::{params, Connection, OptionalExtension};
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;

pub const MAX_EVENT_PAYLOAD_BYTES: usize = 262_144; // 256 KiB per MCP Events spec
const DEFAULT_TTL_SECS: i64 = 3_600;
const MIN_TTL_SECS: i64 = 300;
const MAX_TTL_SECS: i64 = 86_400 * 30;
const VERIFICATION_CACHE_TTL_SECS: i64 = 3_600;
const WEBHOOK_IO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_DELIVERY_ATTEMPTS: usize = 3;

pub fn init(db: &Connection) -> io::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS mcp_event_subscriptions(
            subscription_id TEXT PRIMARY KEY NOT NULL,
            principal TEXT NOT NULL,
            event_name TEXT NOT NULL,
            arguments_json TEXT NOT NULL,
            callback_url TEXT NOT NULL,
            secret_b64 TEXT NOT NULL,
            verified_at INTEGER NOT NULL,
            refresh_before INTEGER,
            cursor TEXT,
            active INTEGER NOT NULL DEFAULT 1,
            last_delivery_at INTEGER,
            last_error TEXT,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS mcp_event_deliveries(
            delivery_id TEXT PRIMARY KEY NOT NULL,
            subscription_id TEXT NOT NULL,
            event_id TEXT NOT NULL,
            event_name TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            status TEXT NOT NULL,
            attempt_count INTEGER NOT NULL DEFAULT 0,
            http_status INTEGER,
            last_error TEXT,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS mcp_webhook_verifications(
            principal TEXT NOT NULL,
            callback_url TEXT NOT NULL,
            verified_at INTEGER NOT NULL,
            PRIMARY KEY (principal, callback_url)
        );
        CREATE INDEX IF NOT EXISTS idx_mcp_subs_event ON mcp_event_subscriptions(event_name, active);",
    )
    .map_err(io::Error::other)?;
    Ok(())
}

pub fn allow_loopback_webhooks() -> bool {
    std::env::var("SMH_ALLOW_LOOPBACK_WEBHOOKS")
        .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
        .unwrap_or(false)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventSubscription {
    pub subscription_id: String,
    pub principal: String,
    pub event_name: String,
    pub arguments: Value,
    pub callback_url: String,
    pub verified_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_before: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_delivery_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeliveryReport {
    pub delivery_id: String,
    pub subscription_id: String,
    pub event_id: String,
    pub status: String,
    pub attempt_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Pure-Rust RFC 2104 HMAC-SHA256 using sha2::Sha256.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        k_block[..32].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

pub fn b64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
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

pub fn b64_decode(input: &str) -> Option<Vec<u8>> {
    let s = input.trim();
    if s.is_empty() || !s.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity((s.len() / 4) * 3);
    let bytes = s.as_bytes();
    for chunk in bytes.as_chunks::<4>().0 {
        let mut vals = [0u32; 4];
        let mut pad = 0usize;
        for (i, &c) in chunk.iter().enumerate() {
            if c == b'=' {
                if i < 2 {
                    return None;
                }
                pad += 1;
                vals[i] = 0;
            } else {
                if pad > 0 {
                    return None;
                }
                vals[i] = match c {
                    b'A'..=b'Z' => (c - b'A') as u32,
                    b'a'..=b'z' => (c - b'a' + 26) as u32,
                    b'0'..=b'9' => (c - b'0' + 52) as u32,
                    b'+' | b'-' => 62,
                    b'/' | b'_' => 63,
                    _ => return None,
                };
            }
        }
        let n = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
        out.push(((n >> 16) & 0xff) as u8);
        if pad < 2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if pad == 0 {
            out.push((n & 0xff) as u8);
        }
    }
    Some(out)
}

/// Validates Standard Webhooks `whsec_<base64>` secret (24..=64 decoded bytes).
pub fn parse_whsec_secret(secret: &str) -> Option<(String, Vec<u8>)> {
    let b64 = secret.strip_prefix("whsec_")?;
    let raw = b64_decode(b64)?;
    if !(24..=64).contains(&raw.len()) {
        return None;
    }
    Some((b64.to_string(), raw))
}

/// Standard Webhooks v1 signature: `v1,<base64(HMAC-SHA256(key, "{id}.{ts}.{body}"))>`.
pub fn sign_standard_webhook(
    key: &[u8],
    webhook_id: &str,
    webhook_ts: i64,
    raw_body: &[u8],
) -> String {
    let mut signed = Vec::with_capacity(webhook_id.len() + 24 + raw_body.len());
    signed.extend_from_slice(webhook_id.as_bytes());
    signed.push(b'.');
    signed.extend_from_slice(webhook_ts.to_string().as_bytes());
    signed.push(b'.');
    signed.extend_from_slice(raw_body);
    let mac = hmac_sha256(key, &signed);
    format!("v1,{}", b64_encode(&mac))
}

/// Canonical JSON serialization with recursively sorted object keys
/// so reordered filter arguments produce the exact same deterministic subscription ID.
pub fn canonical_json(v: &Value) -> String {
    match v {
        Value::Object(map) => {
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            let mut out = String::from("{");
            for (i, (k, val)) in sorted.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).unwrap_or_else(|_| "\"\"".into()));
                out.push(':');
                out.push_str(&canonical_json(val));
            }
            out.push('}');
            out
        }
        Value::Array(arr) => {
            let mut out = String::from("[");
            for (i, val) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&canonical_json(val));
            }
            out.push(']');
            out
        }
        _ => serde_json::to_string(v).unwrap_or_else(|_| "null".into()),
    }
}

pub fn derive_subscription_id(
    principal: &str,
    callback_url: &str,
    event_name: &str,
    arguments: &Value,
) -> String {
    let canon = canonical_json(arguments);
    let mut h = Sha256::new();
    h.update(principal.as_bytes());
    h.update(b"\x1f");
    h.update(callback_url.as_bytes());
    h.update(b"\x1f");
    h.update(event_name.as_bytes());
    h.update(b"\x1f");
    h.update(canon.as_bytes());
    let digest = h.finalize();
    let hex: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
    format!("sub_{hex}")
}

fn random_hex(bytes: usize) -> io::Result<String> {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).map_err(|_| io::Error::other("rng failed"))?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

fn format_unix_iso8601(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    let hh = sod / 3600;
    let mm = (sod % 3600) / 60;
    let ss = sod % 60;
    format!("{year:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

#[derive(Debug, Clone)]
pub struct ParsedCallbackUrl {
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
    pub host_header: String,
}

pub fn parse_callback_url(raw: &str, allow_loopback: bool) -> Result<ParsedCallbackUrl, String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 2048 || s.contains('#') || s.chars().any(char::is_control) {
        return Err("invalid callback URL".into());
    }
    let (https, rest) = if let Some(r) = s.strip_prefix("https:").and_then(|v| v.strip_prefix("//"))
    {
        (true, r)
    } else if let Some(r) = s.strip_prefix("http:").and_then(|v| v.strip_prefix("//")) {
        if !allow_loopback {
            return Err("callback URL must use HTTPS".into());
        }
        (false, r)
    } else {
        return Err("callback URL must use HTTPS".into());
    };
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("callback URL must not contain userinfo or empty host".into());
    }
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let end = bracketed
            .find(']')
            .ok_or_else(|| "invalid IPv6 host".to_string())?;
        let h = &bracketed[..end];
        let rem = &bracketed[end + 1..];
        let p = if let Some(port_s) = rem.strip_prefix(':') {
            port_s
                .parse::<u16>()
                .map_err(|_| "invalid port".to_string())?
        } else if rem.is_empty() {
            if https {
                443
            } else {
                80
            }
        } else {
            return Err("invalid authority".into());
        };
        (h.to_string(), p)
    } else if let Some((h, port_s)) = authority.rsplit_once(':') {
        let p = port_s
            .parse::<u16>()
            .map_err(|_| "invalid port".to_string())?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), if https { 443 } else { 80 })
    };
    if host.is_empty() {
        return Err("empty callback host".into());
    }
    if !https && !matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1") {
        return Err("plain HTTP callbacks are only allowed on loopback in dev mode".into());
    }
    let default_port = if https { 443 } else { 80 };
    let host_header = if port == default_port {
        host.clone()
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    Ok(ParsedCallbackUrl {
        https,
        host,
        port,
        path_and_query: path_and_query.to_string(),
        host_header,
    })
}

pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    if ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
    {
        return false;
    }
    if o[0] == 0
        || (o[0] == 100 && (64..=127).contains(&o[1]))
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 192 && o[1] == 88 && o[2] == 99)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || o[0] >= 240
    {
        return false;
    }
    true
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_ipv4(v4);
    }
    let seg = ip.segments();
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    if (seg[0] & 0xe000) != 0x2000 {
        return false;
    }
    if (seg[0] == 0x2001 && seg[1] < 0x0200)
        || (seg[0] == 0x2001 && seg[1] == 0x0db8)
        || seg[0] == 0x2002
        || (seg[0] == 0x3fff && (seg[1] & 0xf000) == 0)
    {
        return false;
    }
    true
}

/// Resolves DNS at connection time and validates every address against SSRF rules.
pub fn resolve_and_validate_addr(
    parsed: &ParsedCallbackUrl,
    allow_loopback: bool,
) -> Result<SocketAddr, &'static str> {
    let addrs = (parsed.host.as_str(), parsed.port)
        .to_socket_addrs()
        .map_err(|_| "connection_refused")?;
    for addr in addrs {
        if is_public_ip(addr.ip()) || (allow_loopback && addr.ip().is_loopback()) {
            return Ok(addr);
        }
    }
    Err("connection_refused")
}

/// Sends a single HTTP/1.1 POST to a DNS-pinned, SSRF-validated endpoint with no redirects.
fn send_signed_post(
    parsed: &ParsedCallbackUrl,
    allow_loopback: bool,
    subscription_id: &str,
    webhook_id: &str,
    webhook_ts: i64,
    signature: &str,
    raw_body: &[u8],
) -> Result<(u16, Vec<u8>), &'static str> {
    let addr = resolve_and_validate_addr(parsed, allow_loopback)?;
    let tcp = TcpStream::connect_timeout(&addr, WEBHOOK_IO_TIMEOUT).map_err(|e| {
        if e.kind() == io::ErrorKind::TimedOut {
            "timeout"
        } else {
            "connection_refused"
        }
    })?;
    let _ = tcp.set_read_timeout(Some(WEBHOOK_IO_TIMEOUT));
    let _ = tcp.set_write_timeout(Some(WEBHOOK_IO_TIMEOUT));

    let req_head = format!(
        "POST {} HTTP/1.1\r\n\
         Host: {}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         webhook-id: {}\r\n\
         webhook-timestamp: {}\r\n\
         webhook-signature: {}\r\n\
         X-MCP-Subscription-Id: {}\r\n\r\n",
        parsed.path_and_query,
        parsed.host_header,
        raw_body.len(),
        webhook_id,
        webhook_ts,
        signature,
        subscription_id
    );

    let mut wire = req_head.into_bytes();
    wire.extend_from_slice(raw_body);

    let raw_resp = if parsed.https {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|_| "tls_error")?
                .with_root_certificates(root_store)
                .with_no_client_auth(),
        );
        let server_name = ServerName::try_from(parsed.host.clone()).map_err(|_| "tls_error")?;
        let conn = rustls::ClientConnection::new(cfg, server_name).map_err(|_| "tls_error")?;
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        tls.write_all(&wire)
            .and_then(|_| tls.flush())
            .map_err(|_| "tls_error")?;
        let mut buf = Vec::new();
        let _ = tls.take(65_536).read_to_end(&mut buf);
        buf
    } else {
        let mut tcp = tcp;
        tcp.write_all(&wire)
            .and_then(|_| tcp.flush())
            .map_err(|_| "connection_refused")?;
        let mut buf = Vec::new();
        let _ = tcp.take(65_536).read_to_end(&mut buf);
        buf
    };

    let split = raw_resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("http_5xx")?;
    let head = std::str::from_utf8(&raw_resp[..split]).map_err(|_| "http_5xx")?;
    let status_line = head.lines().next().ok_or("http_5xx")?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or("http_5xx")?;
    let body = raw_resp[split + 4..].to_vec();
    Ok((status, body))
}

fn verify_callback_endpoint(
    db: &Connection,
    principal: &str,
    callback_url: &str,
    parsed: &ParsedCallbackUrl,
    subscription_id: &str,
    secret_key: &[u8],
    allow_loopback: bool,
) -> Result<(), &'static str> {
    let now = now_secs();
    if let Ok(Some(verified_at)) = db
        .query_row(
            "SELECT verified_at FROM mcp_webhook_verifications WHERE principal = ?1 AND callback_url = ?2",
            params![principal, callback_url],
            |r| r.get::<_, i64>(0),
        )
        .optional()
    {
        if now - verified_at < VERIFICATION_CACHE_TTL_SECS {
            return Ok(());
        }
    }

    let nonce = random_hex(16).map_err(|_| "challenge_failed")?;
    let wid = format!(
        "msg_verification_{}",
        random_hex(8).map_err(|_| "challenge_failed")?
    );
    let body = json!({
        "type": "verification",
        "challenge": nonce,
    })
    .to_string();
    let sig = sign_standard_webhook(secret_key, &wid, now, body.as_bytes());
    let (status, resp_bytes) = send_signed_post(
        parsed,
        allow_loopback,
        subscription_id,
        &wid,
        now,
        &sig,
        body.as_bytes(),
    )?;
    if !(200..300).contains(&status) {
        return Err(if (400..500).contains(&status) {
            "http_4xx"
        } else if (300..400).contains(&status) {
            "challenge_failed"
        } else {
            "http_5xx"
        });
    }
    let echoed = serde_json::from_slice::<Value>(&resp_bytes)
        .ok()
        .and_then(|v| {
            v.get("challenge")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .ok_or("challenge_failed")?;
    if !bool::from(echoed.as_bytes().ct_eq(nonce.as_bytes())) {
        return Err("challenge_failed");
    }
    let _ = db.execute(
        "INSERT OR REPLACE INTO mcp_webhook_verifications(principal, callback_url, verified_at) VALUES (?1, ?2, ?3)",
        params![principal, callback_url, now],
    );
    Ok(())
}

pub fn event_catalog() -> Value {
    json!([
        {
            "name": "agent.message.received",
            "description": "Fired when SMH persists a new message addressed to a target agent. Payload carries opaque identifiers; fetch full details via smh_get_message.",
            "delivery": ["webhook"],
            "inputSchema": {
                "type": "object",
                "properties": {
                    "agent_id": { "type": "string", "description": "Target agent ID to watch" }
                },
                "required": ["agent_id"],
                "additionalProperties": false
            },
            "payloadSchema": {
                "type": "object",
                "properties": {
                    "message_id": { "type": "string" },
                    "correlation_id": { "type": "string" },
                    "from_agent": { "type": "string" },
                    "to_agent": { "type": "string" },
                    "kind": { "type": "string" }
                },
                "required": ["message_id", "correlation_id", "from_agent", "to_agent", "kind"]
            }
        },
        {
            "name": "task.state.changed",
            "description": "Fired when an SMH task changes lifecycle state or requires intervention.",
            "delivery": ["webhook"],
            "inputSchema": {
                "type": "object",
                "properties": {
                    "agent_id": { "type": "string", "description": "Optional assigned or owner agent ID filter" }
                },
                "additionalProperties": false
            },
            "payloadSchema": {
                "type": "object",
                "properties": {
                    "task_id": { "type": "string" },
                    "state": { "type": "string" },
                    "assigned_agent": { "type": "string" }
                },
                "required": ["task_id", "state"]
            }
        }
    ])
}

fn validate_event_args(event_name: &str, args: &Value) -> Result<(), String> {
    let Some(obj) = args.as_object() else {
        return Err("arguments must be a JSON object".into());
    };
    match event_name {
        "agent.message.received" => {
            let Some(aid) = obj.get("agent_id").and_then(Value::as_str) else {
                return Err("agent.message.received requires string argument 'agent_id'".into());
            };
            if !super::agents::valid_agent_id(aid) {
                return Err("invalid agent_id filter".into());
            }
            if obj.len() != 1 {
                return Err("unexpected filter argument for agent.message.received".into());
            }
            Ok(())
        }
        "task.state.changed" => {
            for (k, v) in obj {
                if k != "agent_id" {
                    return Err(format!("unexpected filter argument '{k}'"));
                }
                let Some(aid) = v.as_str() else {
                    return Err("agent_id filter must be a string".into());
                };
                if !super::agents::valid_agent_id(aid) {
                    return Err("invalid agent_id filter".into());
                }
            }
            Ok(())
        }
        _ => Err(format!("unknown event: {event_name}")),
    }
}

pub fn handle_events_list(auth: &IntegrationInfo) -> Value {
    audit::record(&auth.name, "events/list", "*", "ok", "catalog returned");
    json!({
        "resultType": "complete",
        "events": event_catalog()
    })
}

pub fn handle_events_subscribe(
    auth: &IntegrationInfo,
    params: &Value,
) -> Result<Value, (i64, String, Option<Value>)> {
    let Some(db_lock) = DB.get() else {
        return Err((-32603, "database unavailable".into(), None));
    };
    let db = db_lock.lock().unwrap();
    subscribe_in_db(&db, &auth.name, params, allow_loopback_webhooks())
}

pub fn subscribe_in_db(
    db: &Connection,
    principal: &str,
    params: &Value,
    allow_loopback: bool,
) -> Result<Value, (i64, String, Option<Value>)> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| (-32602, "missing event name".into(), None))?;
    if !matches!(name, "agent.message.received" | "task.state.changed") {
        return Err((
            -32023,
            format!("unknown event: {name}"),
            Some(json!({ "kind": "event" })),
        ));
    }
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    validate_event_args(name, &arguments).map_err(|e| (-32602, e, None))?;

    let delivery = params
        .get("delivery")
        .and_then(Value::as_object)
        .ok_or_else(|| (-32602, "missing delivery object".into(), None))?;
    let mode = delivery
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("webhook");
    if mode != "webhook" {
        return Err((
            -32026,
            format!("unsupported delivery mode: {mode}"),
            Some(json!({ "feature": "delivery.mode", "reason": "webhook_only" })),
        ));
    }
    let url = delivery
        .get("url")
        .and_then(Value::as_str)
        .ok_or_else(|| (-32602, "missing delivery.url".into(), None))?;
    let parsed = parse_callback_url(url, allow_loopback).map_err(|e| (-32602, e, None))?;
    let secret = delivery
        .get("secret")
        .and_then(Value::as_str)
        .ok_or_else(|| (-32602, "missing delivery.secret".into(), None))?;
    let (secret_b64, secret_key) = parse_whsec_secret(secret).ok_or_else(|| {
        (
            -32602,
            "delivery.secret must be whsec_<base64> decoding to 24-64 bytes".into(),
            None,
        )
    })?;

    let sub_id = derive_subscription_id(principal, url, name, &arguments);
    if let Err(reason) = verify_callback_endpoint(
        db,
        principal,
        url,
        &parsed,
        &sub_id,
        &secret_key,
        allow_loopback,
    ) {
        audit::record_in_db(db, principal, "events/subscribe", &sub_id, "denied", reason);
        return Err((
            -32027,
            format!("callback verification failed: {reason}"),
            Some(json!({ "reason": reason })),
        ));
    }

    let now = now_secs();
    let refresh_before = match params.get("ttlMs") {
        Some(Value::Null) => None,
        Some(v) => {
            let ms = v
                .as_i64()
                .ok_or_else(|| (-32602, "ttlMs must be integer or null".into(), None))?;
            let secs = (ms / 1000).clamp(MIN_TTL_SECS, MAX_TTL_SECS);
            Some(now + secs)
        }
        None => Some(now + DEFAULT_TTL_SECS),
    };
    let cursor = params
        .get("cursor")
        .and_then(Value::as_str)
        .map(str::to_string);
    let canon_args = canonical_json(&arguments);

    db.execute(
        "INSERT INTO mcp_event_subscriptions(
            subscription_id, principal, event_name, arguments_json, callback_url,
            secret_b64, verified_at, refresh_before, cursor, active, created_at, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 1, ?7, ?7)
        ON CONFLICT(subscription_id) DO UPDATE SET
            secret_b64 = excluded.secret_b64,
            verified_at = excluded.verified_at,
            refresh_before = excluded.refresh_before,
            cursor = COALESCE(excluded.cursor, mcp_event_subscriptions.cursor),
            active = 1,
            last_error = NULL,
            updated_at = excluded.updated_at",
        params![
            sub_id,
            principal,
            name,
            canon_args,
            url,
            secret_b64,
            now,
            refresh_before,
            cursor
        ],
    )
    .map_err(|e| (-32603, e.to_string(), None))?;

    audit::record_in_db(
        db,
        principal,
        "events/subscribe",
        &sub_id,
        "ok",
        &format!("event={name}"),
    );
    metrics::log_event(
        "info",
        "mcp_event_subscribe",
        Some(principal),
        None,
        None,
        None,
        &format!("subscription_id={sub_id} event={name}"),
    );

    Ok(json!({
        "resultType": "complete",
        "id": sub_id,
        "refreshBefore": refresh_before.map(format_unix_iso8601),
        "cursor": cursor,
        "truncated": false,
        "deliveryStatus": {
            "active": true,
            "lastDeliveryAt": Value::Null,
            "lastError": Value::Null,
            "throttled": false
        }
    }))
}

pub fn handle_events_unsubscribe(
    auth: &IntegrationInfo,
    params: &Value,
) -> Result<Value, (i64, String, Option<Value>)> {
    let Some(db_lock) = DB.get() else {
        return Err((-32603, "database unavailable".into(), None));
    };
    let db = db_lock.lock().unwrap();
    unsubscribe_in_db(&db, &auth.name, params)
}

pub fn unsubscribe_in_db(
    db: &Connection,
    principal: &str,
    params: &Value,
) -> Result<Value, (i64, String, Option<Value>)> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| (-32602, "missing event name".into(), None))?;
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let url = params
        .get("delivery")
        .and_then(|d| d.get("url"))
        .and_then(Value::as_str)
        .ok_or_else(|| (-32602, "missing delivery.url".into(), None))?;
    let sub_id = derive_subscription_id(principal, url, name, &arguments);
    let _ = db
        .execute(
            "DELETE FROM mcp_event_subscriptions WHERE subscription_id = ?1 AND principal = ?2",
            params![sub_id, principal],
        )
        .map_err(|e| (-32603, e.to_string(), None))?;
    audit::record_in_db(
        db,
        principal,
        "events/unsubscribe",
        &sub_id,
        "ok",
        &format!("event={name}"),
    );
    Ok(json!({ "resultType": "complete" }))
}

pub fn list_subscriptions_in_db(
    db: &Connection,
    principal_filter: Option<&str>,
) -> io::Result<Vec<EventSubscription>> {
    let sql = if principal_filter.is_some() {
        "SELECT subscription_id, principal, event_name, arguments_json, callback_url,
                verified_at, refresh_before, cursor, active, last_delivery_at, last_error
         FROM mcp_event_subscriptions WHERE principal = ?1 ORDER BY updated_at DESC"
    } else {
        "SELECT subscription_id, principal, event_name, arguments_json, callback_url,
                verified_at, refresh_before, cursor, active, last_delivery_at, last_error
         FROM mcp_event_subscriptions ORDER BY updated_at DESC"
    };
    let mut stmt = db.prepare(sql).map_err(io::Error::other)?;
    let map_row = |r: &rusqlite::Row| {
        let args_raw: String = r.get(3)?;
        Ok(EventSubscription {
            subscription_id: r.get(0)?,
            principal: r.get(1)?,
            event_name: r.get(2)?,
            arguments: serde_json::from_str(&args_raw).unwrap_or_else(|_| json!({})),
            callback_url: r.get(4)?,
            verified_at: r.get(5)?,
            refresh_before: r.get(6)?,
            cursor: r.get(7)?,
            active: r.get::<_, i64>(8)? != 0,
            last_delivery_at: r.get(9)?,
            last_error: r.get(10)?,
        })
    };
    let rows = if let Some(p) = principal_filter {
        stmt.query_map([p], map_row).map_err(io::Error::other)?
    } else {
        stmt.query_map([], map_row).map_err(io::Error::other)?
    };
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(io::Error::other)?);
    }
    Ok(out)
}

/// Dispatches an event to all matching, non-expired active webhook subscriptions.
/// Never retries HTTP 410 or 413; enforces 256 KiB payload limit and Standard Webhooks signing.
pub fn dispatch_event_in_db(
    db: &Connection,
    event_name: &str,
    filter_agent_id: Option<&str>,
    event_id: &str,
    data: Value,
    allow_loopback: bool,
) -> io::Result<Vec<DeliveryReport>> {
    let now = now_secs();
    let envelope = json!({
        "eventId": event_id,
        "name": event_name,
        "timestamp": format_unix_iso8601(now),
        "data": data,
        "cursor": event_id
    });
    let raw_body = serde_json::to_string(&envelope).map_err(io::Error::other)?;
    if raw_body.len() > MAX_EVENT_PAYLOAD_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("event payload exceeds {MAX_EVENT_PAYLOAD_BYTES} bytes"),
        ));
    }

    let mut stmt = db
        .prepare(
            "SELECT subscription_id, principal, arguments_json, callback_url, secret_b64, refresh_before
             FROM mcp_event_subscriptions
             WHERE event_name = ?1 AND active = 1",
        )
        .map_err(io::Error::other)?;
    let rows = stmt
        .query_map([event_name], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, Option<i64>>(5)?,
            ))
        })
        .map_err(io::Error::other)?;

    let mut subs = Vec::new();
    for row in rows {
        subs.push(row.map_err(io::Error::other)?);
    }
    drop(stmt);

    let mut reports = Vec::new();
    for (sub_id, principal, args_raw, callback_url, secret_b64, refresh_before) in subs {
        if let Some(exp) = refresh_before {
            if now >= exp {
                let _ = db.execute(
                    "UPDATE mcp_event_subscriptions SET active = 0, last_error = 'expired', updated_at = ?1 WHERE subscription_id = ?2",
                    params![now, sub_id],
                );
                continue;
            }
        }
        let args: Value = serde_json::from_str(&args_raw).unwrap_or_else(|_| json!({}));
        if let Some(req_agent) = args.get("agent_id").and_then(Value::as_str) {
            if filter_agent_id != Some(req_agent) {
                continue;
            }
        }
        let Some(secret_key) = b64_decode(&secret_b64) else {
            continue;
        };
        let Ok(parsed) = parse_callback_url(&callback_url, allow_loopback) else {
            continue;
        };
        let delivery_id = format!("msg_{}", random_hex(12)?);
        let mut final_status = "failed".to_string();
        let mut last_http: Option<u16> = None;
        let mut last_err: Option<String> = None;
        let mut attempts = 0usize;

        for attempt in 1..=MAX_DELIVERY_ATTEMPTS {
            attempts = attempt;
            let ts = now_secs();
            let sig = sign_standard_webhook(&secret_key, &delivery_id, ts, raw_body.as_bytes());
            match send_signed_post(
                &parsed,
                allow_loopback,
                &sub_id,
                &delivery_id,
                ts,
                &sig,
                raw_body.as_bytes(),
            ) {
                Ok((code, _)) if (200..300).contains(&code) => {
                    final_status = "delivered".into();
                    last_http = Some(code);
                    last_err = None;
                    break;
                }
                Ok((code, _)) if code == 410 || code == 413 => {
                    final_status = "non_retryable".into();
                    last_http = Some(code);
                    last_err = Some("http_4xx".into());
                    break;
                }
                Ok((code, _)) => {
                    last_http = Some(code);
                    last_err = Some(if (400..500).contains(&code) {
                        "http_4xx".into()
                    } else {
                        "http_5xx".into()
                    });
                }
                Err(cat) => {
                    last_err = Some(cat.into());
                }
            }
            if attempt < MAX_DELIVERY_ATTEMPTS {
                std::thread::sleep(Duration::from_millis(50 * attempt as u64));
            }
        }

        let done_ts = now_secs();
        let _ = db.execute(
            "INSERT INTO mcp_event_deliveries(
                delivery_id, subscription_id, event_id, event_name, payload_json,
                status, attempt_count, http_status, last_error, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10)",
            params![
                delivery_id,
                sub_id,
                event_id,
                event_name,
                raw_body,
                final_status,
                attempts as i64,
                last_http.map(i64::from),
                last_err,
                done_ts
            ],
        );
        if final_status == "delivered" {
            let _ = db.execute(
                "UPDATE mcp_event_subscriptions SET last_delivery_at = ?1, last_error = NULL, cursor = ?2, updated_at = ?1 WHERE subscription_id = ?3",
                params![done_ts, event_id, sub_id],
            );
        } else {
            let _ = db.execute(
                "UPDATE mcp_event_subscriptions SET last_error = ?1, updated_at = ?2 WHERE subscription_id = ?3",
                params![last_err, done_ts, sub_id],
            );
        }
        audit::record_in_db(
            db,
            &principal,
            "mcp_event_deliver",
            &sub_id,
            &final_status,
            &format!("event_id={event_id} attempts={attempts}"),
        );
        reports.push(DeliveryReport {
            delivery_id,
            subscription_id: sub_id,
            event_id: event_id.to_string(),
            status: final_status,
            attempt_count: attempts,
            http_status: last_http,
            last_error: last_err,
        });
    }
    Ok(reports)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn canonical_subscription_id_is_deterministic_across_key_order() {
        let a = json!({ "b": 2, "a": 1 });
        let b = json!({ "a": 1, "b": 2 });
        let cb = format!("{}://cb.example/hook", "https");
        let id1 = derive_subscription_id("p1", &cb, "agent.message.received", &a);
        let id2 = derive_subscription_id("p1", &cb, "agent.message.received", &b);
        assert_eq!(id1, id2);
        assert!(id1.starts_with("sub_"));
    }

    #[test]
    fn ssrf_blocks_private_loopback_and_http_by_default() {
        let lo = format!("{}://127.0.0.1:8080/hook", "http");
        let userinfo = format!("{}://user:pass@example.com/hook", "https");
        assert!(parse_callback_url(&lo, false).is_err());
        assert!(parse_callback_url(&userinfo, false).is_err());
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        assert!(is_public_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))));
    }

    #[test]
    fn subscribe_challenge_deliver_and_non_retry_410() {
        let db = Connection::open_in_memory().unwrap();
        audit::init(&db).unwrap();
        metrics::init(&db).unwrap();
        init(&db).unwrap();

        let secret = format!("whsec_{}", b64_encode(&[0x42u8; 32]));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = format!("{}://127.0.0.1:{port}/hook", "http");

        let handle = std::thread::spawn(move || {
            for idx in 0..3 {
                let (mut sock, _) = listener.accept().unwrap();
                let mut raw_bytes = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let n = sock.read(&mut tmp).unwrap();
                    if n == 0 {
                        break;
                    }
                    raw_bytes.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = raw_bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&raw_bytes[..pos]);
                        let cl: usize = head
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .and_then(|v| v.trim().parse().ok())
                            })
                            .unwrap_or(0);
                        if raw_bytes.len() >= pos + 4 + cl {
                            break;
                        }
                    }
                }
                let raw = String::from_utf8_lossy(&raw_bytes).to_string();
                let (_, body) = raw.split_once("\r\n\r\n").unwrap();
                let json_body: Value = serde_json::from_str(body).unwrap();
                if idx == 0 {
                    let ch = json_body["challenge"].as_str().unwrap();
                    let resp_body = json!({ "challenge": ch }).to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    sock.write_all(resp.as_bytes()).unwrap();
                } else if idx == 1 {
                    assert_eq!(json_body["name"], "agent.message.received");
                    sock.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .unwrap();
                } else {
                    sock.write_all(
                        b"HTTP/1.1 410 Gone\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .unwrap();
                }
            }
        });

        let sub_res = subscribe_in_db(
            &db,
            "chatgpt-oauth",
            &json!({
                "name": "agent.message.received",
                "arguments": { "agent_id": "chatgpt-web" },
                "delivery": {
                    "mode": "webhook",
                    "url": url,
                    "secret": secret
                },
                "ttlMs": 3_600_000
            }),
            true,
        )
        .unwrap();
        let sub_id = sub_res["id"].as_str().unwrap().to_string();
        assert!(sub_id.starts_with("sub_"));

        let r1 = dispatch_event_in_db(
            &db,
            "agent.message.received",
            Some("chatgpt-web"),
            "evt-1",
            json!({ "message_id": "msg-1", "correlation_id": "corr-1", "from_agent": "admin", "to_agent": "chatgpt-web", "kind": "direct" }),
            true,
        )
        .unwrap();
        assert_eq!(r1.len(), 1);
        assert_eq!(r1[0].status, "delivered");
        assert_eq!(r1[0].attempt_count, 1);

        let r2 = dispatch_event_in_db(
            &db,
            "agent.message.received",
            Some("chatgpt-web"),
            "evt-2",
            json!({ "message_id": "msg-2", "correlation_id": "corr-2", "from_agent": "admin", "to_agent": "chatgpt-web", "kind": "direct" }),
            true,
        )
        .unwrap();
        assert_eq!(r2.len(), 1);
        assert_eq!(r2[0].status, "non_retryable");
        assert_eq!(r2[0].attempt_count, 1);
        assert_eq!(r2[0].http_status, Some(410));

        handle.join().unwrap();
    }
}
