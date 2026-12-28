use super::{
    audit,
    mcp::{self, IntegrationInfo},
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
use std::sync::{Arc, Condvar, LazyLock, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

pub const MAX_EVENT_PAYLOAD_BYTES: usize = 262_144; // 256 KiB per MCP Events spec
const DEFAULT_TTL_SECS: i64 = 3_600;
const MAX_TTL_SECS: i64 = 86_400 * 30;
const VERIFICATION_CACHE_TTL_SECS: i64 = 3_600;
const WEBHOOK_IO_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_MAX_DELIVERY_ATTEMPTS: i64 = 5;
const MAX_RETRY_BACKOFF_MS: i64 = 60_000;

static DISPATCH_SIGNAL: LazyLock<(Mutex<bool>, Condvar)> =
    LazyLock::new(|| (Mutex::new(false), Condvar::new()));

pub fn notify_dispatcher() {
    let (lock, cvar) = &*DISPATCH_SIGNAL;
    if let Ok(mut pending) = lock.lock() {
        *pending = true;
        cvar.notify_all();
    }
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn retry_base_ms() -> i64 {
    std::env::var("SMH_WEBHOOK_RETRY_BASE_MS")
        .ok()
        .and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|&ms| (10..=60_000).contains(&ms))
        .unwrap_or(500)
}

fn use_openai_error_codes() -> bool {
    std::env::var("SMH_MCP_EVENTS_PROFILE")
        .map(|v| v.trim().eq_ignore_ascii_case("openai"))
        .unwrap_or(false)
}

#[derive(Copy, Clone, Debug)]
enum EventsErr {
    NotFound,
    Forbidden,
    Unsupported,
    CallbackEndpointError,
}

fn events_err_code(kind: EventsErr) -> i64 {
    if use_openai_error_codes() {
        // OpenAI MCP Events draft (Oct 2026) error code band
        match kind {
            EventsErr::NotFound => -32011,
            EventsErr::Forbidden => -32012,
            EventsErr::Unsupported => -32014,
            EventsErr::CallbackEndpointError => -32015,
        }
    } else {
        // SEP-3415 Final (Nov 2026) error code band
        match kind {
            EventsErr::NotFound => -32023,
            EventsErr::Forbidden => -32024,
            EventsErr::Unsupported => -32026,
            EventsErr::CallbackEndpointError => -32027,
        }
    }
}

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
            principal TEXT NOT NULL DEFAULT '',
            target_agent_id TEXT,
            target_session_id TEXT,
            event_id TEXT NOT NULL,
            event_name TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            status TEXT NOT NULL,
            attempt_count INTEGER NOT NULL DEFAULT 0,
            max_attempts INTEGER NOT NULL DEFAULT 5,
            next_attempt_at INTEGER NOT NULL DEFAULT 0,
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
        CREATE INDEX IF NOT EXISTS idx_mcp_subs_event ON mcp_event_subscriptions(event_name, active);
        CREATE INDEX IF NOT EXISTS idx_mcp_deliveries_due ON mcp_event_deliveries(status, next_attempt_at);",
    )
    .map_err(io::Error::other)?;
    for ddl in [
        "ALTER TABLE mcp_event_deliveries ADD COLUMN principal TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE mcp_event_deliveries ADD COLUMN target_agent_id TEXT",
        "ALTER TABLE mcp_event_deliveries ADD COLUMN target_session_id TEXT",
        "ALTER TABLE mcp_event_deliveries ADD COLUMN max_attempts INTEGER NOT NULL DEFAULT 5",
        "ALTER TABLE mcp_event_deliveries ADD COLUMN next_attempt_at INTEGER NOT NULL DEFAULT 0",
    ] {
        let _ = db.execute(ddl, []);
    }
    Ok(())
}

/// Resets any `in_flight` deliveries left behind by an unclean hub shutdown back to `pending`
/// so the background dispatcher immediately retries them with the same `delivery_id` (`webhook-id`).
pub fn reconcile_on_startup(db: &Connection) -> io::Result<usize> {
    let now_m = now_ms();
    let now_s = now_secs();
    let changed = db
        .execute(
            "UPDATE mcp_event_deliveries
             SET status = 'pending', next_attempt_at = ?1, updated_at = ?2
             WHERE status = 'in_flight'",
            params![now_m, now_s],
        )
        .map_err(io::Error::other)?;
    Ok(changed)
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
    pub principal: String,
    pub event_id: String,
    pub event_name: String,
    pub status: String,
    pub attempt_count: usize,
    pub next_attempt_at: i64,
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

fn is_callback_verified_cached(db: &Connection, principal: &str, callback_url: &str) -> bool {
    let now = now_secs();
    if let Ok(Some(verified_at)) = db
        .query_row(
            "SELECT verified_at FROM mcp_webhook_verifications WHERE principal = ?1 AND callback_url = ?2",
            params![principal, callback_url],
            |r| r.get::<_, i64>(0),
        )
        .optional()
    {
        return now - verified_at < VERIFICATION_CACHE_TTL_SECS;
    }
    false
}

/// Runs the synchronous Standard Webhooks callback challenge handshake completely OUTSIDE the DB mutex.
fn perform_callback_challenge(
    parsed: &ParsedCallbackUrl,
    subscription_id: &str,
    secret_key: &[u8],
    allow_loopback: bool,
) -> Result<i64, &'static str> {
    let now = now_secs();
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
    Ok(now)
}

pub fn event_catalog() -> Vec<Value> {
    vec![
        json!({
            "name": "agent.message.received",
            "description": "Fired when SMH persists a new message addressed to a target agent. Payload carries opaque identifiers; fetch full details via smh_get_message.",
            "delivery": ["webhook"],
            "inputSchema": {
                "type": "object",
                "properties": {
                    "agent_id": { "type": "string", "description": "Target agent ID to watch" },
                    "session_id": { "type": "string", "description": "Optional SMH session ID filter bound to agent_id" }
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
        }),
        json!({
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
        }),
    ]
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
            for (k, v) in obj {
                match k.as_str() {
                    "agent_id" => {}
                    "session_id" => {
                        let Some(sid) = v.as_str() else {
                            return Err("session_id filter must be a string".into());
                        };
                        if !super::agents::valid_agent_id(sid) {
                            return Err("invalid session_id filter".into());
                        }
                    }
                    _ => {
                        return Err(format!(
                            "unexpected filter argument '{k}' for agent.message.received"
                        ));
                    }
                }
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

/// Authorizes an integration principal against the agent/session scope of a subscription.
/// Used both at `events/subscribe` time AND rechecked at every delivery attempt.
pub(crate) fn authorize_event_scope_in_db(
    db: &Connection,
    auth: &IntegrationInfo,
    event_name: &str,
    arguments: &Value,
) -> Result<(), String> {
    let req_agent = arguments.get("agent_id").and_then(Value::as_str);
    let req_session = arguments.get("session_id").and_then(Value::as_str);

    match event_name {
        "agent.message.received" => {
            let Some(aid) = req_agent else {
                return Err("agent_id is required".into());
            };
            if !auth.allows_agent(aid) {
                return Err(format!(
                    "integration '{}' is not authorized for agent '{aid}'",
                    auth.name
                ));
            }
            if let Some(sid) = req_session {
                let owner: Option<String> = db
                    .query_row(
                        "SELECT agent_id FROM agent_sessions WHERE smh_session_id = ?1",
                        [sid],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|e| e.to_string())?;
                match owner {
                    Some(owner_agent) if owner_agent == aid && auth.allows_agent(&owner_agent) => {}
                    Some(_) => {
                        return Err(format!(
                            "session '{sid}' is not owned by authorized agent '{aid}'"
                        ));
                    }
                    None => {
                        return Err(format!("unknown session_id '{sid}'"));
                    }
                }
            }
            Ok(())
        }
        "task.state.changed" => {
            if let Some(aid) = req_agent {
                if !auth.allows_agent(aid) {
                    return Err(format!(
                        "integration '{}' is not authorized for agent '{aid}'",
                        auth.name
                    ));
                }
            } else if !auth.allows_all_agents() {
                return Err(format!(
                    "integration '{}' requires wildcard agent ACL (*) to subscribe without agent_id filter",
                    auth.name
                ));
            }
            Ok(())
        }
        _ => Err(format!("unknown event: {event_name}")),
    }
}

pub fn handle_events_list(
    auth: &IntegrationInfo,
    params: &Value,
) -> Result<Value, (i64, String, Option<Value>)> {
    let catalog = event_catalog();
    let page_size = params
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(10)
        .clamp(1, 50) as usize;
    let offset = match params.get("cursor").and_then(Value::as_str) {
        None | Some("") => 0usize,
        Some(c) => c
            .strip_prefix("offset:")
            .and_then(|n| n.parse::<usize>().ok())
            .ok_or_else(|| (-32602, "invalid cursor".into(), None))?,
    };
    let slice: Vec<Value> = catalog
        .iter()
        .skip(offset)
        .take(page_size)
        .cloned()
        .collect();
    let next_cursor = if offset + slice.len() < catalog.len() {
        Some(format!("offset:{}", offset + slice.len()))
    } else {
        None
    };
    audit::record(&auth.name, "events/list", "*", "ok", "catalog returned");
    let mut out = json!({
        "resultType": "complete",
        "events": slice
    });
    if let Some(nc) = next_cursor {
        out["nextCursor"] = json!(nc);
    }
    Ok(out)
}

struct PreparedSubscription {
    sub_id: String,
    event_name: String,
    arguments: Value,
    callback_url: String,
    parsed: ParsedCallbackUrl,
    secret_b64: String,
    secret_key: Vec<u8>,
    refresh_before: Option<i64>,
    cursor: Option<String>,
    already_verified: bool,
}

fn prepare_subscription_in_db(
    db: &Connection,
    auth: &IntegrationInfo,
    params: &Value,
    allow_loopback: bool,
) -> Result<PreparedSubscription, (i64, String, Option<Value>)> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| (-32602, "missing event name".into(), None))?;
    if !matches!(name, "agent.message.received" | "task.state.changed") {
        return Err((
            events_err_code(EventsErr::NotFound),
            format!("unknown event: {name}"),
            Some(json!({ "kind": "event" })),
        ));
    }
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    validate_event_args(name, &arguments).map_err(|e| (-32602, e, None))?;

    if let Err(reason) = authorize_event_scope_in_db(db, auth, name, &arguments) {
        audit::record_in_db(db, &auth.name, "events/subscribe", name, "denied", &reason);
        return Err((
            events_err_code(EventsErr::Forbidden),
            reason,
            Some(json!({ "reason": "agent_acl_denied" })),
        ));
    }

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
            events_err_code(EventsErr::Unsupported),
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

    let now = now_secs();
    // SEP-3415 & OpenAI: never grant a TTL longer than requested; return null ONLY if ttlMs: null.
    let refresh_before = match params.get("ttlMs") {
        Some(Value::Null) => None,
        Some(v) => {
            let ms = v
                .as_i64()
                .ok_or_else(|| (-32602, "ttlMs must be integer or null".into(), None))?;
            if ms <= 0 {
                return Err((-32602, "ttlMs must be positive or null".into(), None));
            }
            let secs = (ms / 1000).clamp(1, MAX_TTL_SECS);
            Some(now + secs)
        }
        None => Some(now + DEFAULT_TTL_SECS),
    };
    let cursor = params
        .get("cursor")
        .and_then(Value::as_str)
        .map(str::to_string);

    let sub_id = derive_subscription_id(&auth.name, url, name, &arguments);
    let already_verified = is_callback_verified_cached(db, &auth.name, url);

    Ok(PreparedSubscription {
        sub_id,
        event_name: name.to_string(),
        arguments,
        callback_url: url.to_string(),
        parsed,
        secret_b64,
        secret_key,
        refresh_before,
        cursor,
        already_verified,
    })
}

fn persist_subscription_in_db(
    db: &Connection,
    principal: &str,
    prep: &PreparedSubscription,
    verified_at: i64,
) -> Result<Value, (i64, String, Option<Value>)> {
    let now = now_secs();
    let _ = db.execute(
        "INSERT OR REPLACE INTO mcp_webhook_verifications(principal, callback_url, verified_at) VALUES (?1, ?2, ?3)",
        params![principal, prep.callback_url, verified_at],
    );

    // Cursor truncation check: if client passed a non-empty cursor that does not match any
    // retained delivery/cursor for this subscription, signal truncated: true per SEP-3415.
    let truncated = if let Some(req_cursor) = prep.cursor.as_deref() {
        if req_cursor.is_empty() {
            false
        } else {
            let found_delivery: i64 = db
                .query_row(
                    "SELECT count(*) FROM mcp_event_deliveries WHERE subscription_id = ?1 AND event_id = ?2",
                    params![prep.sub_id, req_cursor],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            let found_sub_cursor: i64 = db
                .query_row(
                    "SELECT count(*) FROM mcp_event_subscriptions WHERE subscription_id = ?1 AND cursor = ?2",
                    params![prep.sub_id, req_cursor],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            found_delivery == 0 && found_sub_cursor == 0
        }
    } else {
        false
    };

    let canon_args = canonical_json(&prep.arguments);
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
            prep.sub_id,
            principal,
            prep.event_name,
            canon_args,
            prep.callback_url,
            prep.secret_b64,
            now,
            prep.refresh_before,
            prep.cursor
        ],
    )
    .map_err(|e| (-32603, e.to_string(), None))?;

    audit::record_in_db(
        db,
        principal,
        "events/subscribe",
        &prep.sub_id,
        "ok",
        &format!("event={}", prep.event_name),
    );
    metrics::log_event(
        "info",
        "mcp_event_subscribe",
        Some(principal),
        None,
        None,
        None,
        &format!("subscription_id={} event={}", prep.sub_id, prep.event_name),
    );

    Ok(json!({
        "resultType": "complete",
        "id": prep.sub_id,
        "refreshBefore": prep.refresh_before.map(format_unix_iso8601),
        "cursor": prep.cursor,
        "truncated": truncated,
        "deliveryStatus": {
            "active": true,
            "lastDeliveryAt": Value::Null,
            "lastError": Value::Null,
            "throttled": false
        }
    }))
}

/// Handles `events/subscribe` without holding the shared `DB` mutex across callback verification I/O.
pub fn handle_events_subscribe(
    auth: &IntegrationInfo,
    params: &Value,
) -> Result<Value, (i64, String, Option<Value>)> {
    let Some(db_lock) = DB.get() else {
        return Err((-32603, "database unavailable".into(), None));
    };
    subscribe_with_lock(db_lock, auth, params, allow_loopback_webhooks())
}

pub fn subscribe_with_lock(
    db_lock: &Mutex<Connection>,
    auth: &IntegrationInfo,
    params: &Value,
    allow_loopback: bool,
) -> Result<Value, (i64, String, Option<Value>)> {
    // Phase 1: short DB lock to validate, authorize, and check verification cache.
    let prep = {
        let db = db_lock.lock().unwrap();
        prepare_subscription_in_db(&db, auth, params, allow_loopback)?
    };
    // Phase 2: network challenge handshake strictly OUTSIDE the DB lock.
    let verified_at = if prep.already_verified {
        now_secs()
    } else {
        match perform_callback_challenge(
            &prep.parsed,
            &prep.sub_id,
            &prep.secret_key,
            allow_loopback,
        ) {
            Ok(ts) => ts,
            Err(reason) => {
                let db = db_lock.lock().unwrap();
                audit::record_in_db(
                    &db,
                    &auth.name,
                    "events/subscribe",
                    &prep.sub_id,
                    "denied",
                    reason,
                );
                return Err((
                    events_err_code(EventsErr::CallbackEndpointError),
                    format!("callback verification failed: {reason}"),
                    Some(json!({ "reason": reason })),
                ));
            }
        }
    };
    // Phase 3: short DB lock to persist verified subscription.
    let db = db_lock.lock().unwrap();
    persist_subscription_in_db(&db, &auth.name, &prep, verified_at)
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

pub fn list_deliveries_in_db(db: &Connection, limit: usize) -> io::Result<Vec<DeliveryReport>> {
    let mut stmt = db
        .prepare(
            "SELECT delivery_id, subscription_id, principal, event_id, event_name, status,
                    attempt_count, next_attempt_at, http_status, last_error
             FROM mcp_event_deliveries
             ORDER BY created_at DESC, rowid DESC
             LIMIT ?1",
        )
        .map_err(io::Error::other)?;
    let rows = stmt
        .query_map([limit as i64], |r| {
            Ok(DeliveryReport {
                delivery_id: r.get(0)?,
                subscription_id: r.get(1)?,
                principal: r.get(2)?,
                event_id: r.get(3)?,
                event_name: r.get(4)?,
                status: r.get(5)?,
                attempt_count: r.get::<_, i64>(6)?.max(0) as usize,
                next_attempt_at: r.get(7)?,
                http_status: r.get::<_, Option<i64>>(8)?.map(|v| v as u16),
                last_error: r.get(9)?,
            })
        })
        .map_err(io::Error::other)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(io::Error::other)?);
    }
    Ok(out)
}

/// Durably enqueues `pending` delivery rows in SQLite BEFORE any network transmission occurs.
/// Never performs network I/O while holding `db`.
pub fn enqueue_event_in_db(
    db: &Connection,
    event_name: &str,
    filter_agent_id: Option<&str>,
    filter_session_id: Option<&str>,
    event_id: &str,
    data: Value,
) -> io::Result<Vec<DeliveryReport>> {
    let now_s = now_secs();
    let now_m = now_ms();
    let envelope = json!({
        "eventId": event_id,
        "name": event_name,
        "timestamp": format_unix_iso8601(now_s),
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
            "SELECT subscription_id, principal, arguments_json, refresh_before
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
                r.get::<_, Option<i64>>(3)?,
            ))
        })
        .map_err(io::Error::other)?;

    let mut subs = Vec::new();
    for row in rows {
        subs.push(row.map_err(io::Error::other)?);
    }
    drop(stmt);

    let mut queued = Vec::new();
    for (sub_id, principal, args_raw, refresh_before) in subs {
        if let Some(exp) = refresh_before {
            if now_s >= exp {
                let _ = db.execute(
                    "UPDATE mcp_event_subscriptions SET active = 0, last_error = 'expired', updated_at = ?1 WHERE subscription_id = ?2",
                    params![now_s, sub_id],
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
        if let Some(req_session) = args.get("session_id").and_then(Value::as_str) {
            if filter_session_id != Some(req_session) {
                continue;
            }
        }
        // Per SEP-3415: webhook-id (`delivery_id`) is unique per (subscription, event) delivery
        // and MUST NOT be derived from eventId.
        let delivery_id = format!("msg_{}", random_hex(12)?);
        db.execute(
            "INSERT INTO mcp_event_deliveries(
                delivery_id, subscription_id, principal, target_agent_id, target_session_id,
                event_id, event_name, payload_json, status, attempt_count, max_attempts,
                next_attempt_at, http_status, last_error, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'pending', 0, ?9, ?10, NULL, NULL, ?11, ?11)",
            params![
                delivery_id,
                sub_id,
                principal,
                filter_agent_id,
                filter_session_id,
                event_id,
                event_name,
                raw_body,
                DEFAULT_MAX_DELIVERY_ATTEMPTS,
                now_m,
                now_s
            ],
        )
        .map_err(io::Error::other)?;
        queued.push(DeliveryReport {
            delivery_id,
            subscription_id: sub_id,
            principal,
            event_id: event_id.to_string(),
            event_name: event_name.to_string(),
            status: "pending".into(),
            attempt_count: 0,
            next_attempt_at: now_m,
            http_status: None,
            last_error: None,
        });
    }
    Ok(queued)
}

struct ClaimedDelivery {
    delivery_id: String,
    subscription_id: String,
    principal: String,
    event_id: String,
    event_name: String,
    payload_json: String,
    attempt_count: i64,
    max_attempts: i64,
    disposition: ClaimDisposition,
}

enum ClaimDisposition {
    Ready {
        callback_url: String,
        secret_key: Vec<u8>,
    },
    Terminal {
        status: &'static str,
        reason: String,
        deactivate_sub: bool,
    },
}

fn claim_due_deliveries_in_db(
    db: &Connection,
    now_m: i64,
    limit: usize,
) -> io::Result<Vec<ClaimedDelivery>> {
    let now_s = now_secs();
    let mut stmt = db
        .prepare(
            "SELECT delivery_id, subscription_id, principal, target_agent_id, target_session_id,
                    event_id, event_name, payload_json, attempt_count, max_attempts
             FROM mcp_event_deliveries
             WHERE status = 'pending' AND next_attempt_at <= ?1
             ORDER BY next_attempt_at ASC, rowid ASC
             LIMIT ?2",
        )
        .map_err(io::Error::other)?;
    let rows = stmt
        .query_map(params![now_m, limit as i64], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, i64>(8)?,
                r.get::<_, i64>(9)?,
            ))
        })
        .map_err(io::Error::other)?;

    let mut raw_rows = Vec::new();
    for row in rows {
        raw_rows.push(row.map_err(io::Error::other)?);
    }
    drop(stmt);

    let mut claimed = Vec::with_capacity(raw_rows.len());
    for (
        delivery_id,
        subscription_id,
        stored_principal,
        target_agent_id,
        _target_session_id,
        event_id,
        event_name,
        payload_json,
        attempt_count,
        max_attempts,
    ) in raw_rows
    {
        let updated = db
            .execute(
                "UPDATE mcp_event_deliveries SET status = 'in_flight', updated_at = ?1
                 WHERE delivery_id = ?2 AND status = 'pending'",
                params![now_s, delivery_id],
            )
            .map_err(io::Error::other)?;
        if updated == 0 {
            continue;
        }

        let sub: Option<(String, String, String, String, Option<i64>, i64)> = db
            .query_row(
                "SELECT principal, arguments_json, callback_url, secret_b64, refresh_before, active
                 FROM mcp_event_subscriptions WHERE subscription_id = ?1",
                [&subscription_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()
            .map_err(io::Error::other)?;

        let Some((principal, args_raw, callback_url, secret_b64, refresh_before, active)) = sub
        else {
            claimed.push(ClaimedDelivery {
                delivery_id,
                subscription_id,
                principal: stored_principal,
                event_id,
                event_name,
                payload_json,
                attempt_count,
                max_attempts,
                disposition: ClaimDisposition::Terminal {
                    status: "expired",
                    reason: "subscription_removed".into(),
                    deactivate_sub: false,
                },
            });
            continue;
        };

        if active == 0 {
            claimed.push(ClaimedDelivery {
                delivery_id,
                subscription_id,
                principal,
                event_id,
                event_name,
                payload_json,
                attempt_count,
                max_attempts,
                disposition: ClaimDisposition::Terminal {
                    status: "expired",
                    reason: "subscription_inactive".into(),
                    deactivate_sub: false,
                },
            });
            continue;
        }
        if let Some(exp) = refresh_before {
            if now_s >= exp {
                claimed.push(ClaimedDelivery {
                    delivery_id,
                    subscription_id,
                    principal,
                    event_id,
                    event_name,
                    payload_json,
                    attempt_count,
                    max_attempts,
                    disposition: ClaimDisposition::Terminal {
                        status: "expired",
                        reason: "subscription_expired".into(),
                        deactivate_sub: true,
                    },
                });
                continue;
            }
        }

        // Delivery-time authorization recheck: verify principal is still active AND still
        // authorized for the subscription's agent/session scope (and target_agent_id).
        let live_auth = match mcp::load_active_integration_in_db(db, &principal)? {
            Some(info) => info,
            None => {
                claimed.push(ClaimedDelivery {
                    delivery_id,
                    subscription_id,
                    principal,
                    event_id,
                    event_name,
                    payload_json,
                    attempt_count,
                    max_attempts,
                    disposition: ClaimDisposition::Terminal {
                        status: "unauthorized",
                        reason: "principal_revoked_or_expired".into(),
                        deactivate_sub: true,
                    },
                });
                continue;
            }
        };
        let args_val: Value = serde_json::from_str(&args_raw).unwrap_or_else(|_| json!({}));
        let scope_ok = authorize_event_scope_in_db(db, &live_auth, &event_name, &args_val)
            .and_then(|()| {
                if let Some(ref tid) = target_agent_id {
                    if !live_auth.allows_agent(tid) {
                        return Err(format!(
                            "integration '{}' no longer authorized for agent '{tid}'",
                            live_auth.name
                        ));
                    }
                }
                Ok(())
            });
        if let Err(reason) = scope_ok {
            claimed.push(ClaimedDelivery {
                delivery_id,
                subscription_id,
                principal,
                event_id,
                event_name,
                payload_json,
                attempt_count,
                max_attempts,
                disposition: ClaimDisposition::Terminal {
                    status: "unauthorized",
                    reason,
                    deactivate_sub: true,
                },
            });
            continue;
        }

        let Some(secret_key) = b64_decode(&secret_b64) else {
            claimed.push(ClaimedDelivery {
                delivery_id,
                subscription_id,
                principal,
                event_id,
                event_name,
                payload_json,
                attempt_count,
                max_attempts,
                disposition: ClaimDisposition::Terminal {
                    status: "failed",
                    reason: "invalid_secret".into(),
                    deactivate_sub: true,
                },
            });
            continue;
        };

        claimed.push(ClaimedDelivery {
            delivery_id,
            subscription_id,
            principal,
            event_id,
            event_name,
            payload_json,
            attempt_count,
            max_attempts,
            disposition: ClaimDisposition::Ready {
                callback_url,
                secret_key,
            },
        });
    }
    Ok(claimed)
}

/// Processes one batch of due deliveries. Acquires `db_lock` only for brief claim/finalize
/// transactions — ALL outbound HTTP I/O runs strictly outside `db_lock`.
pub fn process_due_deliveries_step(
    db_lock: &Mutex<Connection>,
    allow_loopback: bool,
) -> io::Result<usize> {
    let claimed = {
        let db = db_lock.lock().unwrap();
        claim_due_deliveries_in_db(&db, now_ms(), 8)?
    };
    let count = claimed.len();
    for job in claimed {
        match job.disposition {
            ClaimDisposition::Terminal {
                status,
                reason,
                deactivate_sub,
            } => {
                let db = db_lock.lock().unwrap();
                let now_s = now_secs();
                let _ = db.execute(
                    "UPDATE mcp_event_deliveries
                     SET status = ?1, last_error = ?2, updated_at = ?3
                     WHERE delivery_id = ?4",
                    params![status, reason, now_s, job.delivery_id],
                );
                if deactivate_sub {
                    let _ = db.execute(
                        "UPDATE mcp_event_subscriptions
                         SET active = 0, last_error = ?1, updated_at = ?2
                         WHERE subscription_id = ?3",
                        params![reason, now_s, job.subscription_id],
                    );
                }
                audit::record_in_db(
                    &db,
                    &job.principal,
                    "mcp_event_deliver",
                    &job.subscription_id,
                    status,
                    &format!(
                        "event={} event_id={} reason={reason}",
                        job.event_name, job.event_id
                    ),
                );
            }
            ClaimDisposition::Ready {
                callback_url,
                secret_key,
            } => {
                // Outbound network I/O strictly OUTSIDE `db_lock`.
                // Reuse the exact same `job.delivery_id` (`webhook-id`) across retries while
                // generating a fresh `webhook-timestamp` and `webhook-signature` per attempt.
                let attempt = job.attempt_count + 1;
                let parsed = parse_callback_url(&callback_url, allow_loopback);
                let send_res = match parsed {
                    Ok(p) => {
                        let ts = now_secs();
                        let sig = sign_standard_webhook(
                            &secret_key,
                            &job.delivery_id,
                            ts,
                            job.payload_json.as_bytes(),
                        );
                        send_signed_post(
                            &p,
                            allow_loopback,
                            &job.subscription_id,
                            &job.delivery_id,
                            ts,
                            &sig,
                            job.payload_json.as_bytes(),
                        )
                    }
                    Err(_) => Err("invalid_url"),
                };

                let now_s = now_secs();
                let now_m = now_ms();
                let (new_status, next_at, http_code, err_str, deactivate_sub) = match send_res {
                    Ok((code, _)) if (200..300).contains(&code) => {
                        ("delivered", 0i64, Some(code), None, false)
                    }
                    Ok((code, _)) if code == 410 => (
                        "non_retryable",
                        0i64,
                        Some(code),
                        Some("http_410_gone".to_string()),
                        true,
                    ),
                    Ok((code, _)) if code == 413 => (
                        "non_retryable",
                        0i64,
                        Some(code),
                        Some("http_413_payload_too_large".to_string()),
                        false,
                    ),
                    Ok((code, _)) => {
                        let cat = if (400..500).contains(&code) {
                            "http_4xx"
                        } else {
                            "http_5xx"
                        };
                        if attempt >= job.max_attempts {
                            ("failed", 0i64, Some(code), Some(cat.to_string()), false)
                        } else {
                            let shift = (attempt - 1).clamp(0, 10) as u32;
                            let backoff = retry_base_ms()
                                .saturating_mul(1i64 << shift)
                                .min(MAX_RETRY_BACKOFF_MS);
                            (
                                "pending",
                                now_m + backoff,
                                Some(code),
                                Some(cat.to_string()),
                                false,
                            )
                        }
                    }
                    Err(cat) => {
                        if attempt >= job.max_attempts {
                            ("failed", 0i64, None, Some(cat.to_string()), false)
                        } else {
                            let shift = (attempt - 1).clamp(0, 10) as u32;
                            let backoff = retry_base_ms()
                                .saturating_mul(1i64 << shift)
                                .min(MAX_RETRY_BACKOFF_MS);
                            (
                                "pending",
                                now_m + backoff,
                                None,
                                Some(cat.to_string()),
                                false,
                            )
                        }
                    }
                };

                // Re-acquire DB lock briefly to persist outcome.
                let db = db_lock.lock().unwrap();
                let _ = db.execute(
                    "UPDATE mcp_event_deliveries
                     SET status = ?1, attempt_count = ?2, next_attempt_at = ?3,
                         http_status = ?4, last_error = ?5, updated_at = ?6
                     WHERE delivery_id = ?7",
                    params![
                        new_status,
                        attempt,
                        next_at,
                        http_code.map(i64::from),
                        err_str,
                        now_s,
                        job.delivery_id
                    ],
                );
                if new_status == "delivered" {
                    let _ = db.execute(
                        "UPDATE mcp_event_subscriptions
                         SET last_delivery_at = ?1, last_error = NULL, cursor = ?2, updated_at = ?1
                         WHERE subscription_id = ?3",
                        params![now_s, job.event_id, job.subscription_id],
                    );
                } else if deactivate_sub {
                    let _ = db.execute(
                        "UPDATE mcp_event_subscriptions
                         SET active = 0, last_error = ?1, updated_at = ?2
                         WHERE subscription_id = ?3",
                        params![err_str, now_s, job.subscription_id],
                    );
                } else {
                    let _ = db.execute(
                        "UPDATE mcp_event_subscriptions
                         SET last_error = ?1, updated_at = ?2
                         WHERE subscription_id = ?3",
                        params![err_str, now_s, job.subscription_id],
                    );
                }
                audit::record_in_db(
                    &db,
                    &job.principal,
                    "mcp_event_deliver",
                    &job.subscription_id,
                    new_status,
                    &format!(
                        "event={} event_id={} attempts={attempt}",
                        job.event_name, job.event_id
                    ),
                );
            }
        }
    }
    Ok(count)
}

/// Starts the background webhook delivery and retry worker thread.
pub fn start_dispatcher() -> io::Result<()> {
    std::thread::Builder::new()
        .name("mcp-events-dispatcher".into())
        .spawn(|| loop {
            let Some(db_lock) = DB.get() else {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            };
            let processed =
                process_due_deliveries_step(db_lock, allow_loopback_webhooks()).unwrap_or(0);
            if processed > 0 {
                continue;
            }
            let (lock, cvar) = &*DISPATCH_SIGNAL;
            if let Ok(mut pending) = lock.lock() {
                if !*pending {
                    let _ = cvar.wait_timeout(pending, Duration::from_millis(150));
                } else {
                    *pending = false;
                }
            }
        })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::time::Instant;

    fn setup_test_db() -> Mutex<Connection> {
        let db = Connection::open_in_memory().unwrap();
        audit::init(&db).unwrap();
        metrics::init(&db).unwrap();
        mcp::init(&db).unwrap();
        super::super::oauth::init(&db).unwrap();
        super::super::sessions::init(&db).unwrap();
        super::super::agents::init(&db).unwrap();
        init(&db).unwrap();
        Mutex::new(db)
    }

    fn insert_integration(db: &Connection, name: &str, agents_csv: &str) {
        let hash = [0x11u8; 32];
        db.execute(
            "INSERT OR REPLACE INTO integrations(name, token_hash) VALUES (?1, ?2)",
            params![name, &hash[..]],
        )
        .unwrap();
        db.execute(
            "INSERT OR REPLACE INTO integration_acls(name, allowed_devices, allowed_plugins, allowed_agents) VALUES (?1, '', '', ?2)",
            params![name, agents_csv],
        )
        .unwrap();
    }

    fn read_http_request(sock: &mut TcpStream) -> (String, String) {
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
        let (h, b) = raw.split_once("\r\n\r\n").unwrap();
        (h.to_string(), b.to_string())
    }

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
    fn negative_authorization_blocks_cross_agent_subscribe_and_revoked_delivery() {
        let db_lock = setup_test_db();
        {
            let db = db_lock.lock().unwrap();
            insert_integration(&db, "int-a", "agent-a");
            insert_integration(&db, "int-b", "agent-b");
        }
        let auth_a = IntegrationInfo {
            name: "int-a".into(),
            credential_id: "cred-a".into(),
            allowed_devices: vec![],
            allowed_plugins: vec![],
            allowed_agents: vec!["agent-a".into()],
        };
        let secret = format!("whsec_{}", b64_encode(&[0x42u8; 32]));
        let url = format!("{}://127.0.0.1:9999/hook", "http");

        // int-a tries to subscribe to agent-b -> Forbidden (-32024)
        let err = subscribe_with_lock(
            &db_lock,
            &auth_a,
            &json!({
                "name": "agent.message.received",
                "arguments": { "agent_id": "agent-b" },
                "delivery": { "mode": "webhook", "url": url, "secret": secret }
            }),
            true,
        )
        .unwrap_err();
        assert_eq!(err.0, -32024);

        // int-a subscribes to agent-a (pre-mark callback verified for unit speed)
        {
            let db = db_lock.lock().unwrap();
            db.execute(
                "INSERT INTO mcp_webhook_verifications(principal, callback_url, verified_at) VALUES (?1, ?2, ?3)",
                params!["int-a", url, now_secs()],
            )
            .unwrap();
        }
        subscribe_with_lock(
            &db_lock,
            &auth_a,
            &json!({
                "name": "agent.message.received",
                "arguments": { "agent_id": "agent-a" },
                "delivery": { "mode": "webhook", "url": url, "secret": secret }
            }),
            true,
        )
        .unwrap();

        // Enqueue event for agent-a, then narrow int-a's ACL before delivery runs!
        {
            let db = db_lock.lock().unwrap();
            let q = enqueue_event_in_db(
                &db,
                "agent.message.received",
                Some("agent-a"),
                None,
                "evt-revoked-1",
                json!({ "message_id": "m1", "correlation_id": "c1", "from_agent": "admin", "to_agent": "agent-a", "kind": "direct" }),
            )
            .unwrap();
            assert_eq!(q.len(), 1);
            // Narrow ACL so int-a no longer has agent-a
            db.execute(
                "UPDATE integration_acls SET allowed_agents = '' WHERE name = 'int-a'",
                [],
            )
            .unwrap();
        }

        let processed = process_due_deliveries_step(&db_lock, true).unwrap();
        assert_eq!(processed, 1);

        let db = db_lock.lock().unwrap();
        let deliveries = list_deliveries_in_db(&db, 10).unwrap();
        assert_eq!(deliveries[0].status, "unauthorized");
        let subs = list_subscriptions_in_db(&db, Some("int-a")).unwrap();
        assert!(!subs[0].active);
    }

    #[test]
    fn durable_enqueue_retry_keeps_webhook_id_and_non_retry_410() {
        let db_lock = setup_test_db();
        {
            let db = db_lock.lock().unwrap();
            insert_integration(&db, "chatgpt-oauth", "chatgpt-web");
        }
        let auth = IntegrationInfo {
            name: "chatgpt-oauth".into(),
            credential_id: "cred-chatgpt".into(),
            allowed_devices: vec![],
            allowed_plugins: vec![],
            allowed_agents: vec!["chatgpt-web".into()],
        };
        let secret = format!("whsec_{}", b64_encode(&[0x42u8; 32]));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = format!("{}://127.0.0.1:{port}/hook", "http");

        let seen_wids = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_clone = Arc::clone(&seen_wids);
        let handle = std::thread::spawn(move || {
            for idx in 0..4 {
                let (mut sock, _) = listener.accept().unwrap();
                let (head, body) = read_http_request(&mut sock);
                let wid = head
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("webhook-id:")
                            .map(|v| v.trim().to_string())
                    })
                    .unwrap_or_default();
                let json_body: Value = serde_json::from_str(&body).unwrap();
                if idx == 0 {
                    // Challenge
                    let ch = json_body["challenge"].as_str().unwrap();
                    let resp_body = json!({ "challenge": ch }).to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    sock.write_all(resp.as_bytes()).unwrap();
                } else if idx == 1 {
                    // Attempt 1 of evt-1 -> 500 (triggers durable retry)
                    seen_clone.lock().unwrap().push(wid);
                    sock.write_all(
                        b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .unwrap();
                } else if idx == 2 {
                    // Attempt 2 of evt-1 -> 200 OK (must have exact same webhook-id!)
                    seen_clone.lock().unwrap().push(wid);
                    sock.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .unwrap();
                } else {
                    // evt-2 -> 410 Gone (must NOT retry)
                    sock.write_all(
                        b"HTTP/1.1 410 Gone\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .unwrap();
                }
            }
        });

        let sub_res = subscribe_with_lock(
            &db_lock,
            &auth,
            &json!({
                "name": "agent.message.received",
                "arguments": { "agent_id": "chatgpt-web" },
                "delivery": { "mode": "webhook", "url": url, "secret": secret },
                "ttlMs": 3_600_000
            }),
            true,
        )
        .unwrap();
        assert!(sub_res["id"].as_str().unwrap().starts_with("sub_"));

        {
            let db = db_lock.lock().unwrap();
            let q = enqueue_event_in_db(
                &db,
                "agent.message.received",
                Some("chatgpt-web"),
                None,
                "evt-1",
                json!({ "message_id": "msg-1", "correlation_id": "corr-1", "from_agent": "admin", "to_agent": "chatgpt-web", "kind": "direct" }),
            )
            .unwrap();
            assert_eq!(q.len(), 1);
            assert_eq!(q[0].status, "pending");
            // SEP-3415: webhook-id MUST NOT equal eventId
            assert_ne!(q[0].delivery_id, "evt-1");
        }

        // First attempt -> 500 -> re-queued as pending with future next_attempt_at
        assert_eq!(process_due_deliveries_step(&db_lock, true).unwrap(), 1);
        {
            let db = db_lock.lock().unwrap();
            let d = list_deliveries_in_db(&db, 10).unwrap();
            assert_eq!(d[0].status, "pending");
            assert_eq!(d[0].attempt_count, 1);
            // Force due immediately for unit test determinism
            db.execute("UPDATE mcp_event_deliveries SET next_attempt_at = 0", [])
                .unwrap();
        }
        // Second attempt -> 200 OK
        assert_eq!(process_due_deliveries_step(&db_lock, true).unwrap(), 1);
        {
            let db = db_lock.lock().unwrap();
            let d = list_deliveries_in_db(&db, 10).unwrap();
            assert_eq!(d[0].status, "delivered");
            assert_eq!(d[0].attempt_count, 2);
        }
        let wids = seen_wids.lock().unwrap();
        assert_eq!(wids.len(), 2);
        assert_eq!(wids[0], wids[1]); // Retry reused identical webhook-id!

        // Now test 410 non-retryable
        {
            let db = db_lock.lock().unwrap();
            enqueue_event_in_db(
                &db,
                "agent.message.received",
                Some("chatgpt-web"),
                None,
                "evt-2",
                json!({ "message_id": "msg-2", "correlation_id": "corr-2", "from_agent": "admin", "to_agent": "chatgpt-web", "kind": "direct" }),
            )
            .unwrap();
        }
        assert_eq!(process_due_deliveries_step(&db_lock, true).unwrap(), 1);
        {
            let db = db_lock.lock().unwrap();
            let d = list_deliveries_in_db(&db, 10).unwrap();
            let r2 = d.iter().find(|x| x.event_id == "evt-2").unwrap();
            assert_eq!(r2.status, "non_retryable");
            assert_eq!(r2.attempt_count, 1);
            assert_eq!(r2.http_status, Some(410));
        }
        handle.join().unwrap();
    }

    #[test]
    fn crash_recovery_requeues_in_flight_deliveries() {
        let db_lock = setup_test_db();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = format!("{}://127.0.0.1:{port}/hook", "http");
        let secret_b64 = b64_encode(&[0x55u8; 32]);

        let handle = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let (_h, body) = read_http_request(&mut sock);
            let v: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(v["eventId"], "evt-crash-1");
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
        });

        {
            let db = db_lock.lock().unwrap();
            insert_integration(&db, "int-rec", "agent-rec");
            let now_s = now_secs();
            db.execute(
                "INSERT INTO mcp_event_subscriptions(
                    subscription_id, principal, event_name, arguments_json, callback_url,
                    secret_b64, verified_at, refresh_before, cursor, active, created_at, updated_at
                 ) VALUES ('sub_rec', 'int-rec', 'agent.message.received', '{\"agent_id\":\"agent-rec\"}', ?1, ?2, ?3, NULL, NULL, 1, ?3, ?3)",
                params![url, secret_b64, now_s],
            )
            .unwrap();
            // Simulate a row stranded in `in_flight` when the hub crashed mid-request
            let payload = json!({
                "eventId": "evt-crash-1",
                "name": "agent.message.received",
                "timestamp": format_unix_iso8601(now_s),
                "data": { "message_id": "m-crash", "correlation_id": "c-crash", "from_agent": "admin", "to_agent": "agent-rec", "kind": "direct" },
                "cursor": "evt-crash-1"
            })
            .to_string();
            db.execute(
                "INSERT INTO mcp_event_deliveries(
                    delivery_id, subscription_id, principal, target_agent_id, target_session_id,
                    event_id, event_name, payload_json, status, attempt_count, max_attempts,
                    next_attempt_at, http_status, last_error, created_at, updated_at
                 ) VALUES ('msg_crash_stable_id', 'sub_rec', 'int-rec', 'agent-rec', NULL, 'evt-crash-1', 'agent.message.received', ?1, 'in_flight', 0, 5, 0, NULL, NULL, ?2, ?2)",
                params![payload, now_s],
            )
            .unwrap();

            let requeued = reconcile_on_startup(&db).unwrap();
            assert_eq!(requeued, 1);
        }

        assert_eq!(process_due_deliveries_step(&db_lock, true).unwrap(), 1);
        let db = db_lock.lock().unwrap();
        let d = list_deliveries_in_db(&db, 5).unwrap();
        assert_eq!(d[0].delivery_id, "msg_crash_stable_id");
        assert_eq!(d[0].status, "delivered");
        handle.join().unwrap();
    }

    #[test]
    fn outbound_webhook_io_does_not_hold_db_mutex() {
        let db_lock = Arc::new(setup_test_db());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = format!("{}://127.0.0.1:{port}/slow", "http");
        let secret_b64 = b64_encode(&[0x33u8; 32]);

        let accepted_tx = Arc::new((Mutex::new(false), Condvar::new()));
        let accepted_srv = Arc::clone(&accepted_tx);
        let srv_handle = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let _ = read_http_request(&mut sock);
            {
                let (m, cv) = &*accepted_srv;
                let mut g = m.lock().unwrap();
                *g = true;
                cv.notify_all();
            }
            // Hold the webhook response open for 350ms to simulate slow remote network I/O
            std::thread::sleep(Duration::from_millis(350));
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
        });

        {
            let db = db_lock.lock().unwrap();
            insert_integration(&db, "int-slow", "agent-slow");
            let now_s = now_secs();
            db.execute(
                "INSERT INTO mcp_event_subscriptions(
                    subscription_id, principal, event_name, arguments_json, callback_url,
                    secret_b64, verified_at, refresh_before, cursor, active, created_at, updated_at
                 ) VALUES ('sub_slow', 'int-slow', 'agent.message.received', '{\"agent_id\":\"agent-slow\"}', ?1, ?2, ?3, NULL, NULL, 1, ?3, ?3)",
                params![url, secret_b64, now_s],
            )
            .unwrap();
            enqueue_event_in_db(
                &db,
                "agent.message.received",
                Some("agent-slow"),
                None,
                "evt-slow-1",
                json!({ "message_id": "m-slow", "correlation_id": "c-slow", "from_agent": "admin", "to_agent": "agent-slow", "kind": "direct" }),
            )
            .unwrap();
        }

        let db_worker = Arc::clone(&db_lock);
        let worker_handle =
            std::thread::spawn(move || process_due_deliveries_step(&db_worker, true).unwrap());

        // Wait until the slow webhook server has actually received the HTTP request (mid-flight)
        {
            let (m, cv) = &*accepted_tx;
            let mut g = m.lock().unwrap();
            while !*g {
                g = cv.wait(g).unwrap();
            }
        }

        // Now acquire the shared DB mutex while the 350ms webhook request is STILL in-flight!
        let start = Instant::now();
        {
            let db = db_lock.lock().unwrap();
            let count: i64 = db
                .query_row("SELECT count(*) FROM mcp_event_deliveries", [], |r| {
                    r.get(0)
                })
                .unwrap();
            assert_eq!(count, 1);
        }
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_millis(150),
            "DB mutex was blocked for {:?} during outbound webhook I/O!",
            elapsed
        );

        assert_eq!(worker_handle.join().unwrap(), 1);
        srv_handle.join().unwrap();
    }
}
