use super::mcp::IntegrationInfo;
use super::DB;
use rusqlite::{params, Connection};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

const ACCESS_TOKEN_TTL_SECS: i64 = 3600;
const AUTH_CODE_TTL: Duration = Duration::from_secs(300);
const CSRF_TTL: Duration = Duration::from_secs(600);
const MAX_CLIENTS: usize = 64;
const MAX_PENDING_CODES: usize = 64;

#[derive(Clone)]
struct PendingAuthForm {
    client_id: String,
    client_name: String,
    redirect_uri: String,
    code_challenge: String,
    state: String,
    scope: String,
    resource: String,
    created: Instant,
}

#[derive(Clone)]
struct PendingAuthCode {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    resource: String,
    integration_name: String,
    devices_csv: String,
    plugins_csv: String,
    agents_csv: Option<String>,
    scope: String,
    created: Instant,
}

struct OAuthMemory {
    forms: HashMap<String, PendingAuthForm>,
    codes: HashMap<[u8; 32], PendingAuthCode>,
    auth_failures: Vec<Instant>,
}

static MEM: LazyLock<Mutex<OAuthMemory>> = LazyLock::new(|| {
    Mutex::new(OAuthMemory {
        forms: HashMap::new(),
        codes: HashMap::new(),
        auth_failures: Vec::new(),
    })
});

pub fn init(db: &Connection) -> io::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS oauth_clients(
            client_id TEXT PRIMARY KEY NOT NULL,
            client_name TEXT NOT NULL,
            redirect_uris TEXT NOT NULL,
            token_endpoint_auth_method TEXT NOT NULL,
            client_secret_hash BLOB,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS oauth_tokens(
            token_hash BLOB PRIMARY KEY NOT NULL,
            refresh_hash BLOB,
            client_id TEXT NOT NULL,
            integration_name TEXT NOT NULL,
            scope TEXT NOT NULL,
            expires_at INTEGER NOT NULL,
            created_at INTEGER NOT NULL
        )",
    )
    .map_err(io::Error::other)
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn random_hex(bytes: usize) -> io::Result<String> {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).map_err(|_| io::Error::other("random source unavailable"))?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

fn b64url_nopad(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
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
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 63) as usize] as char);
        }
    }
    out
}

pub fn pkce_s256(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    b64url_nopad(&digest)
}

pub(super) fn validate_http_authority(uri: &str, origin_only: bool) -> Result<String, &'static str> {
    let policy = super::url_authority::AuthorityPolicy {
        max_len: 512,
        origin_only,
        allow_http_loopback: true,
        case_insensitive_localhost: true,
    };
    super::url_authority::parse_http_authority(uri, policy).map(|p| p.authority_lower)
}

fn valid_redirect_uri(uri: &str) -> bool {
    validate_http_authority(uri, false).is_ok()
}

fn sanitize_integration_name(client_name: &str) -> String {
    let mut s: String = client_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    while s.contains("--") {
        s = s.replace("--", "-");
    }
    let trimmed = s.trim_matches('-');
    let base = if trimmed.is_empty() {
        "oauth-ai"
    } else {
        trimmed
    };
    let mut out = format!("oauth-{base}");
    if out.len() > 32 {
        out.truncate(32);
    }
    out.trim_end_matches('-').to_string()
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

pub fn protected_resource_metadata(public_origin: &str) -> String {
    json!({
        "resource": format!("{public_origin}/mcp"),
        "authorization_servers": [public_origin],
        "bearer_methods_supported": ["header"],
        "scopes_supported": ["mcp:tools", "files:read", "sysinfo:read"]
    })
    .to_string()
}

pub fn auth_server_metadata(public_origin: &str) -> String {
    json!({
        "issuer": public_origin,
        "authorization_endpoint": format!("{public_origin}/oauth/authorize"),
        "token_endpoint": format!("{public_origin}/oauth/token"),
        "registration_endpoint": format!("{public_origin}/oauth/register"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post"],
        "scopes_supported": ["mcp:tools", "files:read", "sysinfo:read"]
    })
    .to_string()
}

#[derive(Deserialize)]
struct RegisterRequest {
    #[serde(default)]
    client_name: Option<String>,
    redirect_uris: Vec<String>,
    #[serde(default)]
    token_endpoint_auth_method: Option<String>,
}

fn oauth_err(code: u16, error: &str, desc: &str) -> (u16, String) {
    (
        code,
        json!({ "error": error, "error_description": desc }).to_string(),
    )
}

pub fn register_client(body: &[u8]) -> (u16, String) {
    let req = match serde_json::from_slice::<RegisterRequest>(body) {
        Ok(r) => r,
        Err(_) => return oauth_err(400, "invalid_client_metadata", "invalid JSON payload"),
    };
    if req.redirect_uris.is_empty()
        || req.redirect_uris.len() > 8
        || !req.redirect_uris.iter().all(|u| valid_redirect_uri(u))
    {
        return oauth_err(
            400,
            "invalid_redirect_uri",
            "redirect_uris must contain 1-8 valid https or loopback URIs",
        );
    }
    let auth_method = req.token_endpoint_auth_method.as_deref().unwrap_or("none");
    if auth_method != "none" && auth_method != "client_secret_post" {
        return oauth_err(
            400,
            "invalid_client_metadata",
            "supported token_endpoint_auth_method values: none, client_secret_post",
        );
    }
    let client_name = req
        .client_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 64 && !s.chars().any(char::is_control))
        .unwrap_or("MCP Client")
        .to_string();
    let Ok(client_id_hex) = random_hex(12) else {
        return oauth_err(500, "server_error", "random source unavailable");
    };
    let client_id = format!("smh_cli_{client_id_hex}");
    let (client_secret, secret_hash): (Option<String>, Option<Vec<u8>>) =
        if auth_method == "client_secret_post" {
            let Ok(sec_hex) = random_hex(24) else {
                return oauth_err(500, "server_error", "random source unavailable");
            };
            let sec = format!("smh_sec_{sec_hex}");
            let h: [u8; 32] = Sha256::digest(sec.as_bytes()).into();
            (Some(sec), Some(h.to_vec()))
        } else {
            (None, None)
        };
    let uris_json = serde_json::to_string(&req.redirect_uris).unwrap_or_else(|_| "[]".into());
    let now = now_unix();
    {
        let db = DB.get().unwrap().lock().unwrap();
        let count: usize = db
            .query_row("SELECT count(*) FROM oauth_clients", [], |r| r.get(0))
            .unwrap_or(MAX_CLIENTS);
        if count >= MAX_CLIENTS {
            return oauth_err(400, "invalid_client_metadata", "client registry full");
        }
        if db
            .execute(
                "INSERT INTO oauth_clients(client_id, client_name, redirect_uris, token_endpoint_auth_method, client_secret_hash, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![client_id, client_name, uris_json, auth_method, secret_hash, now],
            )
            .is_err()
        {
            return oauth_err(500, "server_error", "failed to save client");
        }
    }
    super::audit::record("oauth", "oauth_register", &client_id, "ok", &client_name);
    let mut resp = json!({
        "client_id": client_id,
        "client_name": client_name,
        "redirect_uris": req.redirect_uris,
        "token_endpoint_auth_method": auth_method,
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "client_id_issued_at": now
    });
    if let Some(sec) = client_secret {
        resp["client_secret"] = Value::String(sec);
        resp["client_secret_expires_at"] = json!(0);
    }
    (201, resp.to_string())
}

struct OAuthClientRecord {
    name: String,
    uris: Vec<String>,
    method: String,
    secret_hash: Option<Vec<u8>>,
}

fn load_client(client_id: &str) -> io::Result<Option<OAuthClientRecord>> {
    let db = DB.get().unwrap().lock().unwrap();
    let mut stmt = db
        .prepare(
            "SELECT client_name, redirect_uris, token_endpoint_auth_method, client_secret_hash FROM oauth_clients WHERE client_id=?1",
        )
        .map_err(io::Error::other)?;
    let mut rows = stmt.query([client_id]).map_err(io::Error::other)?;
    if let Some(row) = rows.next().map_err(io::Error::other)? {
        let name: String = row.get(0).map_err(io::Error::other)?;
        let uris_raw: String = row.get(1).map_err(io::Error::other)?;
        let method: String = row.get(2).map_err(io::Error::other)?;
        let secret_hash: Option<Vec<u8>> = row.get(3).map_err(io::Error::other)?;
        let uris: Vec<String> = serde_json::from_str(&uris_raw).unwrap_or_default();
        Ok(Some(OAuthClientRecord {
            name,
            uris,
            method,
            secret_hash,
        }))
    } else {
        Ok(None)
    }
}

fn append_query_params(uri: &str, pairs: &[(&str, &str)]) -> String {
    let mut qs = form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        if !v.is_empty() {
            qs.append_pair(k, v);
        }
    }
    let encoded = qs.finish();
    if encoded.is_empty() {
        return uri.to_string();
    }
    let sep = if uri.contains('?') { '&' } else { '?' };
    format!("{uri}{sep}{encoded}")
}

fn consent_page(form_token: &str, form: &PendingAuthForm, error_msg: &str) -> String {
    let client_name = escape_html(&form.client_name);
    let client_id = escape_html(&form.client_id);
    let redirect_uri = escape_html(&form.redirect_uri);
    let scope = if form.scope.is_empty() {
        "mcp:tools".to_string()
    } else {
        escape_html(&form.scope)
    };
    let default_name = sanitize_integration_name(&form.client_name);
    let err_html = if error_msg.is_empty() {
        String::new()
    } else {
        format!(
            "<p style=\"color:#a61b1b;font-weight:600\">{}</p>",
            escape_html(error_msg)
        )
    };
    format!(
        "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Authorize MCP Client | SMH</title><style>*{{box-sizing:border-box}}body{{margin:0;background:#f4f6fa;color:#192840;font:16px/1.5 system-ui}}main{{width:min(92%,520px);margin:48px auto;background:white;border:1px solid #dde3ed;border-radius:16px;padding:28px}}h1{{margin:0 0 8px;font-size:24px}}p{{color:#526480;margin:6px 0 14px}}label{{display:block;margin:10px 0 4px;font-size:14px;font-weight:600}}input{{width:100%;padding:9px;border:1px solid #ccd6e6;border-radius:8px;font-size:15px}}.row{{display:flex;gap:10px;margin-top:18px}}button{{flex:1;padding:10px;border-radius:8px;border:1px solid #ccd6e6;cursor:pointer;font-weight:600}}.approve{{background:#243b66;color:white;border-color:#243b66}}.deny{{background:white;color:#243b66}}code{{background:#edf0f5;padding:2px 6px;border-radius:6px;font-size:13px}}</style><main><h1>Authorize AI Assistant</h1><p><strong>{client_name}</strong> (<code>{client_id}</code>) wants MCP access.</p><p>Redirect: <code>{redirect_uri}</code><br>Scope: <code>{scope}</code></p>{err_html}<form method=\"post\" action=\"/oauth/authorize\"><input type=\"hidden\" name=\"csrf\" value=\"{form_token}\"><label>Admin username<input name=\"user\" value=\"admin\" required maxlength=\"128\"></label><label>Admin password<input type=\"password\" name=\"password\" required maxlength=\"512\"></label><label>Integration name<input name=\"integration\" value=\"{default_name}\" required maxlength=\"32\"></label><label>Allowed devices (* or comma-separated IDs)<input name=\"devices\" value=\"*\" maxlength=\"256\"></label><label>Allowed plugins (* or comma-separated plugin IDs)<input name=\"plugins\" value=\"*\" maxlength=\"128\"></label><label>Allowed agents (empty=none, *=all, or comma-separated IDs)<input name=\"agents\" value=\"\" maxlength=\"256\"></label><div class=\"row\"><button class=\"approve\" name=\"decision\" value=\"approve\">Approve</button><button class=\"deny\" name=\"decision\" value=\"deny\" formnovalidate>Deny</button></div></form></main></html>"
    )
}

pub fn render_authorize(query: &str) -> (u16, String) {
    let params: HashMap<String, String> = form_urlencoded::parse(query.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let response_type = params
        .get("response_type")
        .map(String::as_str)
        .unwrap_or("");
    let client_id = params.get("client_id").map(String::as_str).unwrap_or("");
    let redirect_uri = params.get("redirect_uri").map(String::as_str).unwrap_or("");
    let challenge = params
        .get("code_challenge")
        .map(String::as_str)
        .unwrap_or("");
    let method = params
        .get("code_challenge_method")
        .map(String::as_str)
        .unwrap_or("");
    let state = params.get("state").cloned().unwrap_or_default();
    let scope = params
        .get("scope")
        .cloned()
        .unwrap_or_else(|| "mcp:tools".into());
    let resource = params.get("resource").cloned().unwrap_or_default();

    let Ok(Some(client)) = load_client(client_id) else {
        return (400, "Unknown OAuth client_id.".into());
    };
    let client_name = client.name;
    let uris = client.uris;
    if !uris.iter().any(|u| u == redirect_uri) {
        return (400, "Unregistered redirect_uri.".into());
    }
    if response_type != "code"
        || method != "S256"
        || challenge.len() < 43
        || challenge.len() > 128
        || !challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return (
            400,
            "OAuth 2.1 requires response_type=code and PKCE S256 code_challenge.".into(),
        );
    }
    let Ok(csrf) = random_hex(24) else {
        return (500, "Random source unavailable.".into());
    };
    let form = PendingAuthForm {
        client_id: client_id.to_string(),
        client_name,
        redirect_uri: redirect_uri.to_string(),
        code_challenge: challenge.to_string(),
        state,
        scope,
        resource,
        created: Instant::now(),
    };
    {
        let mut mem = MEM.lock().unwrap();
        mem.forms.retain(|_, v| v.created.elapsed() < CSRF_TTL);
        if mem.forms.len() >= MAX_PENDING_CODES {
            return (429, "Too many pending authorization requests.".into());
        }
        mem.forms.insert(csrf.clone(), form.clone());
    }
    (200, consent_page(&csrf, &form, ""))
}

pub fn submit_authorize(
    body: &[u8],
    admin_user: &str,
    admin_pass: &str,
) -> (u16, String, Option<String>) {
    let fields: HashMap<String, String> = form_urlencoded::parse(body)
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let csrf = fields.get("csrf").map(String::as_str).unwrap_or("");
    let decision = fields.get("decision").map(String::as_str).unwrap_or("deny");

    let form = {
        let mut mem = MEM.lock().unwrap();
        mem.forms.retain(|_, v| v.created.elapsed() < CSRF_TTL);
        let Some(f) = mem.forms.get(csrf).cloned() else {
            return (
                400,
                "Authorization request expired or invalid.".into(),
                None,
            );
        };
        f
    };

    if decision != "approve" {
        MEM.lock().unwrap().forms.remove(csrf);
        super::audit::record(
            "admin",
            "oauth_deny",
            &form.client_id,
            "denied",
            &form.client_name,
        );
        let loc = append_query_params(
            &form.redirect_uri,
            &[("error", "access_denied"), ("state", &form.state)],
        );
        return (302, String::new(), Some(loc));
    }

    {
        let mut mem = MEM.lock().unwrap();
        mem.auth_failures
            .retain(|t| t.elapsed() < Duration::from_secs(60));
        if mem.auth_failures.len() >= 5 {
            return (
                429,
                consent_page(
                    csrf,
                    &form,
                    "Too many failed attempts. Try again in one minute.",
                ),
                None,
            );
        }
    }

    let supplied_user = fields.get("user").map(String::as_str).unwrap_or("");
    let supplied_pass = fields
        .get("password")
        .map(String::as_bytes)
        .unwrap_or_default();
    let pass_ok =
        bool::from(Sha256::digest(supplied_pass).ct_eq(&Sha256::digest(admin_pass.as_bytes())));
    if !pass_ok || supplied_user != admin_user {
        MEM.lock().unwrap().auth_failures.push(Instant::now());
        return (
            401,
            consent_page(csrf, &form, "Invalid admin username or password."),
            None,
        );
    }

    let integration_name = fields
        .get("integration")
        .map(String::as_str)
        .unwrap_or("")
        .trim();
    if !crate::valid_id(integration_name) {
        return (
            400,
            consent_page(
                csrf,
                &form,
                "Integration name must be 1-32 ASCII letters, digits, - or _.",
            ),
            None,
        );
    }
    let devices_raw = fields.get("devices").map(String::as_str).unwrap_or("*");
    let plugins_raw = fields.get("plugins").map(String::as_str).unwrap_or("*");
    let Some(devs) = super::mcp::parse_device_acl(devices_raw) else {
        return (
            400,
            consent_page(csrf, &form, "Invalid allowed devices list."),
            None,
        );
    };
    let Some(plugs) = super::mcp::parse_plugin_acl(plugins_raw) else {
        return (
            400,
            consent_page(
                csrf,
                &form,
                "Invalid allowed plugins list (use * or comma-separated plugin IDs).",
            ),
            None,
        );
    };
    let agents_csv = match fields.get("agents").map(String::as_str) {
        Some(raw) => match super::mcp::parse_agent_acl(raw) {
            Some(agents) => Some(agents.join(",")),
            None => {
                return (
                    400,
                    consent_page(
                        csrf,
                        &form,
                        "Invalid allowed agents list (use empty for none, *, or comma-separated agent IDs).",
                    ),
                    None,
                );
            }
        },
        None => None,
    };

    let Ok(code_hex) = random_hex(24) else {
        return (500, "Random source unavailable.".into(), None);
    };
    let code = format!("smh_code_{code_hex}");
    let code_hash: [u8; 32] = Sha256::digest(code.as_bytes()).into();
    let pending = PendingAuthCode {
        client_id: form.client_id.clone(),
        redirect_uri: form.redirect_uri.clone(),
        code_challenge: form.code_challenge.clone(),
        resource: form.resource.clone(),
        integration_name: integration_name.to_string(),
        devices_csv: devs.join(","),
        plugins_csv: plugs.join(","),
        agents_csv,
        scope: form.scope.clone(),
        created: Instant::now(),
    };
    {
        let mut mem = MEM.lock().unwrap();
        mem.forms.remove(csrf);
        mem.auth_failures.clear();
        mem.codes.retain(|_, v| v.created.elapsed() < AUTH_CODE_TTL);
        if mem.codes.len() >= MAX_PENDING_CODES {
            return (429, "Too many pending authorization codes.".into(), None);
        }
        mem.codes.insert(code_hash, pending);
    }
    super::audit::record(
        "admin",
        "oauth_approve",
        integration_name,
        "ok",
        &format!("client={}", form.client_id),
    );
    let loc = append_query_params(
        &form.redirect_uri,
        &[("code", &code), ("state", &form.state)],
    );
    (302, String::new(), Some(loc))
}

fn verify_client_auth(
    client_id: &str,
    client_secret: Option<&str>,
) -> Result<(String, Vec<String>), (u16, String)> {
    let Ok(Some(client)) = load_client(client_id) else {
        return Err(oauth_err(401, "invalid_client", "unknown client_id"));
    };
    if client.method == "client_secret_post" {
        let Some(sec) = client_secret else {
            return Err(oauth_err(401, "invalid_client", "missing client_secret"));
        };
        let supplied: [u8; 32] = Sha256::digest(sec.as_bytes()).into();
        let ok = client
            .secret_hash
            .as_deref()
            .filter(|h| h.len() == 32)
            .map(|h| bool::from(h.ct_eq(&supplied)))
            .unwrap_or(false);
        if !ok {
            return Err(oauth_err(401, "invalid_client", "invalid client_secret"));
        }
    }
    Ok((client.name, client.uris))
}

pub fn exchange_token(body: &[u8]) -> (u16, String) {
    let fields: HashMap<String, String> = form_urlencoded::parse(body)
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let grant_type = fields.get("grant_type").map(String::as_str).unwrap_or("");
    let client_id = fields.get("client_id").map(String::as_str).unwrap_or("");
    let client_secret = fields.get("client_secret").map(String::as_str);

    if let Err(err) = verify_client_auth(client_id, client_secret) {
        return err;
    }

    match grant_type {
        "authorization_code" => {
            let code = fields.get("code").map(String::as_str).unwrap_or("");
            let redirect_uri = fields.get("redirect_uri").map(String::as_str).unwrap_or("");
            let verifier = fields
                .get("code_verifier")
                .map(String::as_str)
                .unwrap_or("");
            let resource = fields.get("resource").map(String::as_str).unwrap_or("");
            if code.is_empty() || verifier.len() < 43 || verifier.len() > 128 {
                return oauth_err(
                    400,
                    "invalid_grant",
                    "missing code or invalid code_verifier",
                );
            }
            let code_hash: [u8; 32] = Sha256::digest(code.as_bytes()).into();
            let pending = {
                let mut mem = MEM.lock().unwrap();
                mem.codes.retain(|_, v| v.created.elapsed() < AUTH_CODE_TTL);
                mem.codes.remove(&code_hash)
            };
            let Some(pending) = pending else {
                return oauth_err(
                    400,
                    "invalid_grant",
                    "authorization code invalid or expired",
                );
            };
            if pending.client_id != client_id || pending.redirect_uri != redirect_uri {
                return oauth_err(400, "invalid_grant", "client_id or redirect_uri mismatch");
            }
            if !pending.resource.is_empty() && !resource.is_empty() && pending.resource != resource
            {
                return oauth_err(400, "invalid_grant", "resource indicator mismatch");
            }
            let computed = pkce_s256(verifier);
            if !bool::from(computed.as_bytes().ct_eq(pending.code_challenge.as_bytes())) {
                return oauth_err(400, "invalid_grant", "PKCE verification failed");
            }
            let (Ok(at_hex), Ok(rt_hex)) = (random_hex(32), random_hex(32)) else {
                return oauth_err(500, "server_error", "random source unavailable");
            };
            let access_token = format!("smh_at_{at_hex}");
            let refresh_token = format!("smh_rt_{rt_hex}");
            let at_hash: [u8; 32] = Sha256::digest(access_token.as_bytes()).into();
            let rt_hash: [u8; 32] = Sha256::digest(refresh_token.as_bytes()).into();
            let now = now_unix();
            let expires_at = now + ACCESS_TOKEN_TTL_SECS;
            {
                let db = DB.get().unwrap().lock().unwrap();
                if persist_oauth_acl_in_db(
                    &db,
                    &pending.integration_name,
                    &pending.devices_csv,
                    &pending.plugins_csv,
                    pending.agents_csv.as_deref(),
                )
                .is_err()
                {
                    return oauth_err(500, "server_error", "failed to persist integration ACL");
                }
                if db
                    .execute(
                        "INSERT INTO oauth_tokens(token_hash, refresh_hash, client_id, integration_name, scope, expires_at, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                        params![
                            &at_hash[..],
                            &rt_hash[..],
                            client_id,
                            pending.integration_name,
                            pending.scope,
                            expires_at,
                            now
                        ],
                    )
                    .is_err()
                {
                    return oauth_err(500, "server_error", "failed to persist OAuth token");
                }
            }
            super::audit::record(
                &pending.integration_name,
                "oauth_token",
                client_id,
                "ok",
                "authorization_code",
            );
            (
                200,
                json!({
                    "access_token": access_token,
                    "token_type": "Bearer",
                    "expires_in": ACCESS_TOKEN_TTL_SECS,
                    "refresh_token": refresh_token,
                    "scope": pending.scope
                })
                .to_string(),
            )
        }
        "refresh_token" => {
            let rt = fields
                .get("refresh_token")
                .map(String::as_str)
                .unwrap_or("");
            if rt.is_empty() || rt.len() > 256 {
                return oauth_err(400, "invalid_grant", "missing refresh_token");
            }
            let supplied_rt: [u8; 32] = Sha256::digest(rt.as_bytes()).into();
            let (Ok(at_hex), Ok(rt_hex)) = (random_hex(32), random_hex(32)) else {
                return oauth_err(500, "server_error", "random source unavailable");
            };
            let new_at = format!("smh_at_{at_hex}");
            let new_rt = format!("smh_rt_{rt_hex}");
            let new_at_hash: [u8; 32] = Sha256::digest(new_at.as_bytes()).into();
            let new_rt_hash: [u8; 32] = Sha256::digest(new_rt.as_bytes()).into();
            let now = now_unix();
            let expires_at = now + ACCESS_TOKEN_TTL_SECS;

            let matched = {
                let db = DB.get().unwrap().lock().unwrap();
                let mut stmt = match db.prepare(
                    "SELECT token_hash, refresh_hash, client_id, integration_name, scope FROM oauth_tokens WHERE refresh_hash IS NOT NULL",
                ) {
                    Ok(s) => s,
                    Err(_) => return oauth_err(500, "server_error", "db error"),
                };
                let mut found: Option<(Vec<u8>, String, String)> = None;
                if let Ok(rows) = stmt.query_map([], |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                    ))
                }) {
                    for row in rows.flatten() {
                        if row.1.len() == 32
                            && bool::from(row.1.as_slice().ct_eq(&supplied_rt))
                            && row.2 == client_id
                        {
                            found = Some((row.0, row.3, row.4));
                        }
                    }
                }
                drop(stmt);
                if let Some((old_at_hash, integration_name, scope)) = found {
                    match rotate_refresh_token_in_db(
                        &db,
                        &old_at_hash,
                        &supplied_rt,
                        client_id,
                        &new_at_hash,
                        &new_rt_hash,
                        expires_at,
                        now,
                    ) {
                        Ok(true) => Some((integration_name, scope)),
                        Ok(false) => None,
                        Err(_) => {
                            return oauth_err(500, "server_error", "failed to rotate OAuth token")
                        }
                    }
                } else {
                    None
                }
            };
            let Some((integration_name, scope)) = matched else {
                return oauth_err(400, "invalid_grant", "invalid refresh_token");
            };
            super::audit::record(
                &integration_name,
                "oauth_refresh",
                client_id,
                "ok",
                "refresh_token rotated",
            );
            (
                200,
                json!({
                    "access_token": new_at,
                    "token_type": "Bearer",
                    "expires_in": ACCESS_TOKEN_TTL_SECS,
                    "refresh_token": new_rt,
                    "scope": scope
                })
                .to_string(),
            )
        }
        _ => oauth_err(
            400,
            "unsupported_grant_type",
            "supported grants: authorization_code, refresh_token",
        ),
    }
}

pub fn authenticate(auth_header: Option<&str>) -> io::Result<Option<IntegrationInfo>> {
    let Some(token) = auth_header.and_then(|v| v.strip_prefix("Bearer ")) else {
        return Ok(None);
    };
    if !token.starts_with("smh_at_") || token.len() > 256 {
        return Ok(None);
    }
    let supplied: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    let now = now_unix();
    let db = DB.get().unwrap().lock().unwrap();
    let mut stmt = db
        .prepare("SELECT token_hash, integration_name, expires_at FROM oauth_tokens")
        .map_err(io::Error::other)?;
    let mut matched_name: Option<String> = None;
    for row in stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })
        .map_err(io::Error::other)?
    {
        let (stored, name, expires_at) = row.map_err(io::Error::other)?;
        if stored.len() == 32 && bool::from(stored.as_slice().ct_eq(&supplied)) && expires_at > now
        {
            matched_name = Some(name);
        }
    }
    if let Some(name) = matched_name {
        let (allowed_devices, allowed_plugins, allowed_agents) =
            super::mcp::load_acl_in_db(&db, &name)?;
        Ok(Some(IntegrationInfo {
            name,
            credential_id: super::mcp::credential_fingerprint(&supplied),
            allowed_devices,
            allowed_plugins,
            allowed_agents,
        }))
    } else {
        Ok(None)
    }
}

#[allow(clippy::too_many_arguments)]
fn rotate_refresh_token_in_db(
    db: &Connection,
    old_at_hash: &[u8],
    old_rt_hash: &[u8; 32],
    client_id: &str,
    new_at_hash: &[u8; 32],
    new_rt_hash: &[u8; 32],
    expires_at: i64,
    now: i64,
) -> rusqlite::Result<bool> {
    let changed = db.execute(
        "UPDATE oauth_tokens
         SET token_hash = ?1, refresh_hash = ?2, expires_at = ?3, created_at = ?4
         WHERE token_hash = ?5 AND refresh_hash = ?6 AND client_id = ?7",
        params![
            &new_at_hash[..],
            &new_rt_hash[..],
            expires_at,
            now,
            old_at_hash,
            &old_rt_hash[..],
            client_id
        ],
    )?;
    match changed {
        1 => Ok(true),
        0 => Ok(false),
        _ => Err(rusqlite::Error::InvalidQuery),
    }
}

fn persist_oauth_acl_in_db(
    db: &Connection,
    name: &str,
    devices_csv: &str,
    plugins_csv: &str,
    agents_csv: Option<&str>,
) -> io::Result<()> {
    db.execute(
        "INSERT INTO integration_acls(name, allowed_devices, allowed_plugins, allowed_agents)
         VALUES (?1, ?2, ?3, COALESCE(?4, ''))
         ON CONFLICT(name) DO UPDATE SET
           allowed_devices = excluded.allowed_devices,
           allowed_plugins = excluded.allowed_plugins,
           allowed_agents = CASE WHEN ?4 IS NOT NULL THEN ?4 ELSE integration_acls.allowed_agents END",
        params![name, devices_csv, plugins_csv, agents_csv],
    )
    .map_err(io::Error::other)?;
    Ok(())
}

pub fn revoke_integration_in_db(db: &Connection, name: &str) -> io::Result<usize> {
    db.execute("DELETE FROM oauth_tokens WHERE integration_name=?1", [name])
        .map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_s256_matches_rfc7636_vector() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(
            pkce_s256(verifier),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn validates_redirect_uris_strictly() {
        let tls = "https:";
        let plain = "http:";
        // Allowed
        assert!(valid_redirect_uri(&format!("{tls}//client.test/cb")));
        assert!(valid_redirect_uri(&format!("{tls}//client.test:8443/cb?state=1")));
        assert!(valid_redirect_uri(&format!("{tls}//[::1]:8443/cb")));
        assert!(valid_redirect_uri(&format!("{plain}//127.0.0.1:9999/cb")));
        assert!(valid_redirect_uri(&format!("{plain}//127.0.0.1/cb")));
        assert!(valid_redirect_uri(&format!("{plain}//localhost:3000/cb")));
        assert!(valid_redirect_uri(&format!("{plain}//[::1]:3000/cb")));
        assert!(valid_redirect_uri(&format!("{plain}//[::1]/cb")));

        // Rejected: non-loopback http, prefix bypasses, userinfo, backslashes, fragments
        assert!(!valid_redirect_uri(&format!("{plain}//remote.test/cb")));
        assert!(!valid_redirect_uri(&format!("{plain}//localhost.attacker.test/cb")));
        assert!(!valid_redirect_uri(&format!("{plain}//127.0.0.1.attacker.test/cb")));
        assert!(!valid_redirect_uri(&format!("{plain}//[::1].attacker.test/cb")));
        assert!(!valid_redirect_uri(&format!("{plain}//localhost@attacker.test/cb")));
        assert!(!valid_redirect_uri(&format!("{tls}//user:pass@client.test/cb")));
        assert!(!valid_redirect_uri(&format!("{tls}//client.test\\@evil.test/cb")));
        assert!(!valid_redirect_uri(&format!("{plain}//127.0.0.2:9999/cb")));
        assert!(!valid_redirect_uri(&format!("{plain}//0.0.0.0:9999/cb")));
        assert!(!valid_redirect_uri("javascript:alert(1)"));
        assert!(!valid_redirect_uri(&format!("{tls}//client.test/cb#frag")));

        // Allowed: valid compressed & IPv4-mapped IPv6 HTTPS and boundary ports
        assert!(valid_redirect_uri(&format!("{tls}//[2001:db8::1]:8443/cb")));
        assert!(valid_redirect_uri(&format!("{tls}//[::ffff:192.0.2.1]/cb")));
        assert!(valid_redirect_uri(&format!("{tls}//client.test:1/cb")));
        assert!(valid_redirect_uri(&format!("{tls}//client.test:65535/cb")));
        assert!(valid_redirect_uri(&format!("{tls}//Client.Test/cb?a=1")));

        // Rejected: malformed IPv6 syntax (caught by std::net::Ipv6Addr::from_str)
        assert!(!valid_redirect_uri(&format!("{tls}//[:::/cb")));
        assert!(!valid_redirect_uri(&format!("{tls}//[:::]/cb")));
        assert!(!valid_redirect_uri(&format!("{tls}//[1::2::3]/cb")));
        assert!(!valid_redirect_uri(&format!("{tls}//[1:2:3:4:5:6:7:8:9]/cb")));
        assert!(!valid_redirect_uri(&format!("{tls}//[::1%25lo]/cb")));
        assert!(!valid_redirect_uri(&format!("{tls}//[::ffff:999.0.0.1]/cb")));
        assert!(!valid_redirect_uri(&format!("{tls}//[::gggg]/cb")));
        assert!(!valid_redirect_uri(&format!("{plain}//[::]/cb")));

        // Rejected: malformed DNS labels (63/253 limits, hyphen boundaries, trailing dot)
        let label_63 = "a".repeat(63);
        let label_64 = "a".repeat(64);
        assert!(valid_redirect_uri(&format!("{tls}//{label_63}.test/cb")));
        assert!(!valid_redirect_uri(&format!("{tls}//{label_64}.test/cb")));
        let host_253 = format!("{label_63}.{label_63}.{label_63}.{}", "b".repeat(61));
        assert_eq!(host_253.len(), 253);
        assert!(valid_redirect_uri(&format!("{tls}//{host_253}/cb")));
        let host_254 = format!("{label_63}.{label_63}.{label_63}.{}", "b".repeat(62));
        assert_eq!(host_254.len(), 254);
        assert!(!valid_redirect_uri(&format!("{tls}//{host_254}/cb")));
        assert!(!valid_redirect_uri(&format!("{tls}//-leading.test/cb")));
        assert!(!valid_redirect_uri(&format!("{tls}//trailing-.test/cb")));
        assert!(!valid_redirect_uri(&format!("{tls}//a.-b.test/cb")));
        assert!(!valid_redirect_uri(&format!("{tls}//a.b-.test/cb")));
        assert!(!valid_redirect_uri(&format!("{tls}//client.test./cb")));

        // Rejected: malformed numeric-only IPv4 aliases & non-loopback numeric TLD
        assert!(!valid_redirect_uri(&format!("{plain}//0177.0.0.1/cb")));
        assert!(!valid_redirect_uri(&format!("{plain}//127.1/cb")));
        assert!(!valid_redirect_uri(&format!("{plain}//2130706433/cb")));
        assert!(!valid_redirect_uri(&format!("{plain}//999.999.999.999/cb")));
        assert!(!valid_redirect_uri(&format!("{tls}//0177.0.0.1/cb")));
        assert!(!valid_redirect_uri(&format!("{tls}//127.1/cb")));
        assert!(!valid_redirect_uri(&format!("{tls}//2130706433/cb")));
        assert!(!valid_redirect_uri(&format!("{tls}//0x7f.0.0.1/cb")));

        // Exact callback comparison is never normalized/lowercased
        let registered = format!("{tls}//Client.Test/Callback?mode=1");
        let lower = format!("{tls}//client.test/callback?mode=1");
        assert!(valid_redirect_uri(&registered));
        assert!(valid_redirect_uri(&lower));
        assert_ne!(registered, lower);

        // Rejected: malformed authority / ports / controls
        assert!(!valid_redirect_uri(&format!("{tls}//")));
        assert!(!valid_redirect_uri(&format!("{tls}///path")));
        assert!(!valid_redirect_uri(&format!("{tls}//client.test:/cb")));
        assert!(!valid_redirect_uri(&format!("{tls}//client.test:0/cb")));
        assert!(!valid_redirect_uri(&format!("{tls}//client.test:65536/cb")));
        assert!(!valid_redirect_uri(&format!("{tls}//client.test:80abc/cb")));
        assert!(!valid_redirect_uri(&format!("{tls}//client.test:80:90/cb")));
        assert!(!valid_redirect_uri(&format!("{tls}//[::1/cb")));
        assert!(!valid_redirect_uri(&format!("{tls}//[::1]extra/cb")));
        assert!(!valid_redirect_uri(&format!("{tls}//[]/cb")));
        assert!(!valid_redirect_uri(&format!("{tls}//client..test/cb")));
        assert!(!valid_redirect_uri(&format!("{tls}//client.test/cb\r\n")));
        assert!(!valid_redirect_uri(&format!("{tls}//client.test/a b")));
    }

    #[test]
    fn public_origin_host_enforces_strict_origin_only() {
        use super::super::public_mcp::parse_origin_host;
        assert_eq!(
            parse_origin_host("https://Hub.Test:8443/").unwrap(),
            ("https://Hub.Test:8443".to_string(), "hub.test:8443".to_string())
        );
        assert_eq!(
            parse_origin_host("http://127.0.0.1:8787").unwrap(),
            ("http://127.0.0.1:8787".to_string(), "127.0.0.1:8787".to_string())
        );
        assert_eq!(
            parse_origin_host("http://[::1]:8787").unwrap(),
            ("http://[::1]:8787".to_string(), "[::1]:8787".to_string())
        );
        assert!(parse_origin_host("http://localhost.attacker.test").is_err());
        assert!(parse_origin_host("http://127.0.0.1@attacker.test").is_err());
        assert!(parse_origin_host("https://hub.test/mcp").is_err());
        assert!(parse_origin_host("https://hub.test?x=1").is_err());
        assert!(parse_origin_host("https://hub.test:0").is_err());
        assert!(parse_origin_host("https://hub.test:70000").is_err());
        assert!(parse_origin_host("https://hub.test\\evil").is_err());
    }

    #[test]
    fn oauth_acl_upsert_persists_and_preserves_allowed_agents() {
        let db = Connection::open_in_memory().unwrap();
        super::super::mcp::init(&db).unwrap();

        // 1. New integration omitting agents defaults to empty (default-deny).
        persist_oauth_acl_in_db(&db, "chatgpt", "office", "files", None).unwrap();
        let (devs, plugs, agents) = super::super::mcp::load_acl_in_db(&db, "chatgpt").unwrap();
        assert_eq!(devs, vec!["office"]);
        assert_eq!(plugs, vec!["files"]);
        assert!(agents.is_empty());

        // 2. Explicit agent grant persists.
        persist_oauth_acl_in_db(&db, "chatgpt", "office", "files,demo-echo", Some("agent-a"))
            .unwrap();
        let (_, plugs2, agents2) = super::super::mcp::load_acl_in_db(&db, "chatgpt").unwrap();
        assert_eq!(plugs2, vec!["files", "demo-echo"]);
        assert_eq!(agents2, vec!["agent-a"]);

        // 3. Re-auth omitting agents preserves existing allowed_agents (never wipes it).
        persist_oauth_acl_in_db(&db, "chatgpt", "", "", None).unwrap();
        let (devs3, plugs3, agents3) = super::super::mcp::load_acl_in_db(&db, "chatgpt").unwrap();
        assert!(devs3.is_empty());
        assert!(plugs3.is_empty());
        assert_eq!(agents3, vec!["agent-a"]);

        // 4. Explicit empty string clears allowed_agents back to default-deny.
        persist_oauth_acl_in_db(&db, "chatgpt", "", "", Some("")).unwrap();
        let (_, _, agents4) = super::super::mcp::load_acl_in_db(&db, "chatgpt").unwrap();
        assert!(agents4.is_empty());
    }

    #[test]
    fn atomic_refresh_rotation_updates_single_row_and_preserves_old_on_error() {
        let db = Connection::open_in_memory().unwrap();
        init(&db).unwrap();

        let old_at = [1u8; 32];
        let old_rt = [2u8; 32];
        let new_at = [3u8; 32];
        let new_rt = [4u8; 32];
        let colliding_at = [9u8; 32];
        let colliding_rt = [8u8; 32];

        db.execute(
            "INSERT INTO oauth_tokens(token_hash, refresh_hash, client_id, integration_name, scope, expires_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![&old_at[..], &old_rt[..], "cli-a", "oauth-a", "mcp:tools", 1000i64, 500i64],
        )
        .unwrap();
        db.execute(
            "INSERT INTO oauth_tokens(token_hash, refresh_hash, client_id, integration_name, scope, expires_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![&colliding_at[..], &colliding_rt[..], "cli-b", "oauth-b", "mcp:tools", 1000i64, 500i64],
        )
        .unwrap();

        // 1) No matching row (wrong client_id / wrong refresh hash) -> Ok(false), old row untouched.
        assert!(!rotate_refresh_token_in_db(&db, &old_at, &old_rt, "cli-wrong", &new_at, &new_rt, 2000, 1500).unwrap());
        assert!(!rotate_refresh_token_in_db(&db, &old_at, &[7u8; 32], "cli-a", &new_at, &new_rt, 2000, 1500).unwrap());

        // 2) Uniqueness collision on PRIMARY KEY token_hash -> Err, old row PRESERVED untouched!
        assert!(rotate_refresh_token_in_db(&db, &old_at, &old_rt, "cli-a", &colliding_at, &new_rt, 2000, 1500).is_err());
        let old_still_present: i64 = db
            .query_row(
                "SELECT count(*) FROM oauth_tokens WHERE token_hash = ?1 AND refresh_hash = ?2",
                params![&old_at[..], &old_rt[..]],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(old_still_present, 1, "old row must survive uniqueness collision");

        // 3) Successful rotation updates exactly 1 row, preserves client/integration/scope, invalidates old.
        assert!(rotate_refresh_token_in_db(&db, &old_at, &old_rt, "cli-a", &new_at, &new_rt, 4600, 1000).unwrap());
        let total_rows: i64 = db
            .query_row("SELECT count(*) FROM oauth_tokens", [], |r| r.get(0))
            .unwrap();
        assert_eq!(total_rows, 2, "rotation must not duplicate rows");

        let (cid, int_name, scope, exp, created): (String, String, String, i64, i64) = db
            .query_row(
                "SELECT client_id, integration_name, scope, expires_at, created_at FROM oauth_tokens WHERE token_hash = ?1 AND refresh_hash = ?2",
                params![&new_at[..], &new_rt[..]],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .unwrap();
        assert_eq!((cid.as_str(), int_name.as_str(), scope.as_str(), exp, created), ("cli-a", "oauth-a", "mcp:tools", 4600, 1000));

        // Replaying old refresh hash now matches 0 rows -> Ok(false).
        assert!(!rotate_refresh_token_in_db(&db, &old_at, &old_rt, "cli-a", &[5u8; 32], &[6u8; 32], 5000, 2000).unwrap());

        // 4) DB error propagates instead of claiming success.
        let broken_db = Connection::open_in_memory().unwrap();
        assert!(rotate_refresh_token_in_db(&broken_db, &old_at, &old_rt, "cli-a", &new_at, &new_rt, 4600, 1000).is_err());
    }
}
